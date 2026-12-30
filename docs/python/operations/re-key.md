# Re-key (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The server makes a new key with the attributes of the old one, its
*Name* included, and links each to the other. What looks the key up by
name finds the new one from then on.

The old key is not destroyed: it is what decrypts the data it encrypted.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.re_key` |
| Request | `ReKeyRequest` |
| Response | `ReKeyResponse` |

<!-- /generated -->

## Basic example

Replaces a key with a new one that has the same attributes.

```python
replaced = client.re_key(key)
print("old key:", key)
print("new key:", replaced.unique_identifier)
```

The *Name* moves to the new key, so a program that finds the key by its name
gets the new one. Keep the old key to decrypt what it encrypted.

## Advanced example

Prepares the change of a key one week before. With *Offset*, the new key
becomes Active by itself after that time, and the program follows the
*Link* of the old key to find its replacement.

```python
from datetime import timedelta

from kmipkit import Item
from kmipkit.constants import LinkType


def replacement_of(identifier: str) -> str | None:
    """The key that replaces this one, if there is one."""
    # Link in 2.0 and 2.1, Replacement Object Link in 3.0.
    wanted = Item.link_tag(LinkType.REPLACEMENT_OBJECT_LINK, client.version)
    read = client.get_attributes(identifier, attribute_references=[wanted])
    for attribute in read.attributes or []:
        link = attribute.as_link()
        # In 2.x, a Link may be of another type.
        if link is not None and link[0] == LinkType.REPLACEMENT_OBJECT_LINK:
            return link[1]
    return None


client.re_key(key, offset=int(timedelta(days=7).total_seconds()))
print(key, "will be replaced by", replacement_of(key))
```

*Offset* counts from the moment the new key is made (its *Initial Date*).
Until the week passes the new key is Pre-Active, and the old one is the one
to encrypt with. Some servers leave the old key Deactivated after the
Re-key, also with an *Offset* (Eviden KMS 5.30.0, formerly Cosmian KMS, does): with them no key is
Active until the *Offset* passes.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the key to replace. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `offset` | `int \| None` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new key. |
| `attributes` | `Attributes \| None` | *Attributes* for the new key that differ from the old one. |
| `protection_storage_masks` | `Sequence[int] \| None` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the new key. |

## What can go wrong

- **Old data is still under the old key**: keep it until that data is encrypted again. *Re-key* does not do it.
- **The new key may not be Active**: its dates are those of the old key moved by the *Offset*. Look at its *State* before using it.
- **Only once for each key**: the next time, the one to replace is the new key.

## Related

[Re-key Key Pair](re-key-key-pair.md), [Activate](activate.md), [Revoke](revoke.md), [Locate](locate.md).

<!-- /generated -->
