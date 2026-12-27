# Destroy (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The server destroys the key, or makes it impossible to reach. What it
knows about the object (its name, its dates, its state) stays, as a
record that it existed.

Only an object that is not Active is destroyed: a new one, or one that
was deactivated or revoked before.

> [!WARNING]
> **It cannot be undone**: what only that key could decrypt is lost.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.destroy` |
| Request | `DestroyRequest` |
| Response | `DestroyResponse` |

<!-- /generated -->

## Basic example

Destroys a key that is already out of use (Deactivated).

```python
from kmipkit import ServerError

try:
    destroyed = client.destroy(key)
    print(destroyed.unique_identifier, "is destroyed")
except ServerError as refused:  # it is still Active, for example
    print(refused.message)
```

## Advanced example

Destroys the two keys of a pair, whatever their state. `client.retire` is
not an operation of KMIP: it reads the *State*, takes the key out of use if
it is Active (*Revoke*, or *Deactivate* in KMIP 3.0) and sends *Destroy*.

```python
from kmipkit import RevocationReason, ServerError
from kmipkit.constants import ResultReason, RevocationReasonCode

# The two reasons KMIP has for an object that is not there: a server gives one or the other.
NOT_THERE = (ResultReason.ITEM_NOT_FOUND, ResultReason.OBJECT_NOT_FOUND)

reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, "the service was closed")
for identifier in (private_key, public_key):
    try:
        client.retire(identifier, reason.to_item())
        print(identifier, "is destroyed")
    except ServerError as refused:
        if refused.result_reason not in NOT_THERE:
            raise
        # Not there any more: another program destroyed it, or the server did.
        print(identifier, "was already gone")
```

It sends up to three messages. If one fails, what was done before it stays
done, and calling it again goes on from there. If the program knows the
state, `state=State.ACTIVE` saves the first message.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object to destroy. Absent, only in KMIP 2.x, means the ID Placeholder. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object. |

## What can go wrong

- **It is still Active**: revoke it first (*Revoke*, or *Deactivate* in 3.0).
- **A pair is two objects**: each key is destroyed with a request of its own.
- **The name may stay taken** by the record of the destroyed object.

## Related

[Revoke](revoke.md), [Deactivate](deactivate.md), [Obliterate](obliterate.md), [Archive](archive.md).

<!-- /generated -->
