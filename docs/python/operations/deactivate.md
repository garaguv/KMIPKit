# Deactivate (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

Makes the object Deactivated, with its *Deactivation Date* now. It may
have a *Deactivation Reason*. It is new in KMIP 3.0: in 2.0 and 2.1 the
same is done with *Revoke* and a reason that is not a compromise.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.deactivate` |
| Request | `DeactivateRequest` |
| Response | `DeactivateResponse` |

<!-- /generated -->

## Basic example

Ends the use of a key that is not compromised.

```python
deactivated = client.deactivate(unique_identifier=key)
print(deactivated.unique_identifier, "is no longer in use")
```

## Advanced example

Says why the key is taken out of use, and checks the result. The message
stays with the key, for whoever asks later.

```python
from kmipkit import Item
from kmipkit.constants import DeactivationReasonCode, State, Tag

reason = Item.structure(
    Tag.DEACTIVATION_REASON,
    Item.enumeration(Tag.DEACTIVATION_REASON_CODE, DeactivationReasonCode.UNSPECIFIED),
    Item.text(Tag.DEACTIVATION_MESSAGE, "replaced by invoices-2027"),
)
client.deactivate(unique_identifier=key, deactivation_reason=reason)

wanted = [Tag.STATE, Tag.DEACTIVATION_REASON]
attributes = client.get_attributes(key, attribute_references=wanted).attributes
state = attributes.get(Tag.STATE)
if state is None or state.get_enumeration() != State.DEACTIVATED:
    raise RuntimeError(f"{key} is still in use")
kept = attributes.get(Tag.DEACTIVATION_REASON)
message = kept.child(Tag.DEACTIVATION_MESSAGE) if kept is not None else None
print("deactivated:", message.get_text() if message is not None else "no message kept")
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | **Required.** *Unique Identifier* of the object to deactivate. |
| `deactivation_reason` | `Item \| Structure \| None` | *Deactivation Reason*. An item with tag `Tag.DEACTIVATION_REASON`. |
| `deactivation_date` | `int \| None` | *Deactivation Date*: when the deactivation happened, in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything. Use *Revoke*.
- **There is no way back**: a deactivated object is not activated again.

## Related

[Revoke](revoke.md), [Destroy](destroy.md), [Activate](activate.md).

<!-- /generated -->
