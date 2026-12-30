# Set Attribute (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

If the object does not have the attribute, it is added; if it has it, it
is replaced. It is the simplest way for an attribute with a single value.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.set_attribute` |
| Request | `SetAttributeRequest` |
| Response | `SetAttributeResponse` |

<!-- /generated -->

## Basic example

Writes who to ask about a key. It does not matter whether the attribute had
a value before.

```python
from kmipkit import Item
from kmipkit.constants import Tag

client.set_attribute(key, Item.text(Tag.CONTACT_INFORMATION, "security@example.com"))

read = client.get_attributes(key, attribute_references=[Tag.CONTACT_INFORMATION])
contact = read.attributes.get(Tag.CONTACT_INFORMATION)
print(contact.get_text() if contact is not None else "no contact")
```

## Advanced example

Makes an Active key expire in a year: it stops encrypting a month before
(*Protect Stop Date*), and is Deactivated on the last day. The server
changes the state by itself when the date comes.

```python
from datetime import datetime, timedelta, timezone

from kmipkit import Item
from kmipkit.constants import Tag


def expire(identifier: str, when: datetime, notice: timedelta) -> None:
    """Nothing new is protected with the key in the last `notice`."""
    last_day = int(when.timestamp())
    last_protection = int((when - notice).timestamp())
    # The order counts: Protect Stop Date cannot be later than Deactivation Date.
    client.set_attribute(identifier, Item.date_time(Tag.DEACTIVATION_DATE, last_day))
    client.set_attribute(identifier, Item.date_time(Tag.PROTECT_STOP_DATE, last_protection))


end = datetime.now(timezone.utc) + timedelta(days=365)
expire(key, end, notice=timedelta(days=30))

read = client.get_attributes(key, attribute_references=[Tag.DEACTIVATION_DATE])
date = read.attributes.get(Tag.DEACTIVATION_DATE)
if date is not None:
    print("until", datetime.fromtimestamp(date.get_date_time() or 0, timezone.utc))
```

Make the new key before that day: [Re-key](re-key.md).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object to set the attribute of. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `new_attribute` | `Item \| Attributes \| Structure \| None` | **Required.** *New Attribute*: the attribute and its new value. The item of one attribute. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The attribute has several values**: the server cannot know which to replace. Use *Modify Attribute* with the current one.
- **The attribute is read-only**: the server sets it.

## Related

[Add Attribute](add-attribute.md), [Modify Attribute](modify-attribute.md), [Adjust Attribute](adjust-attribute.md), [Get Attributes](get-attributes.md).

<!-- /generated -->
