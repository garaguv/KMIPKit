# Add Attribute (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

For an attribute that may have several values (a *Name*, a *Link*), it
adds another and leaves the others. For one that has a single value, it
sets it, if the object has none. It never changes an existing value.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.add_attribute` |
| Request | `AddAttributeRequest` |
| Response | `AddAttributeResponse` |

<!-- /generated -->

## Basic example

Gives a key a second name. The first one stays.

```python
from kmipkit import Name

client.add_attribute(key, Name("invoices-archive").to_item())

found = client.locate(name="invoices-archive").unique_identifiers or ()
print("found by its new name:", key in map(str, found))
```

## Advanced example

Adds an attribute of your own, that KMIP does not define: to which cost
center the key belongs. It has a vendor (your organization), a name and a
value, and *Locate* can find keys by it.

```python
from kmipkit import Attributes, Item, ServerError
from kmipkit.constants import ResultReason

cost_center = Item.vendor_attribute(("example", "Cost Center"), "ES-204")
try:
    client.add_attribute(key, cost_center)
except ServerError as refused:
    if refused.result_reason != ResultReason.UNSUPPORTED_ATTRIBUTE:
        raise
    print("this server does not store attributes of others")
else:
    found = client.locate(attributes=Attributes(cost_center))
    print(len(found.unique_identifiers or ()), "keys of ES-204")
```

Use the same vendor and the same spelling in every program: they are what
tells one attribute from another.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object to add the attribute to. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `new_attribute` | `Item \| Attributes \| Structure \| None` | **Required.** *New Attribute*: the attribute to add. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The object already has it**: use *Set Attribute* or *Modify Attribute*.
- **The attribute is read-only**: the server sets it (dates, *State*, *Digest*...).

## Related

[Set Attribute](set-attribute.md), [Modify Attribute](modify-attribute.md), [Delete Attribute](delete-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
