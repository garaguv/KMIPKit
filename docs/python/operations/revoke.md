# Revoke (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

In KMIP 2.0 and 2.1, the *Revocation Reason* decides what happens:
*Key Compromise* or *CA Compromise* makes the object Compromised; any
other reason makes it Deactivated. In KMIP 3.0 it always makes it
Compromised, and *Deactivate* is the operation for a key that is
no longer needed.

A key that is Deactivated or Compromised protects nothing new. Whether
it still decrypts or verifies what it protected is the server's policy.

> [!WARNING]
> **There is no way back**: a revoked object is not activated again, and what it
> encrypted may stop being readable. Check the server's policy, and encrypt
> again with the new key before revoking the old one.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.revoke` |
| Request | `RevokeRequest` |
| Response | `RevokeResponse` |

<!-- /generated -->

## Basic example

Takes out of use a key that is no longer needed, and says why.

```python
from kmipkit import RevocationReason
from kmipkit.constants import RevocationReasonCode

reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION, "the contract ended")
client.revoke(key, reason.to_item())
```

In KMIP 3.0 use [*Deactivate*](deactivate.md) for this: there, *Revoke* says
that the key is compromised, whatever the reason.

## Advanced example

A laptop with a copy of the key was stolen. The request says since when the
key is not to be trusted (*Compromise Occurrence Date*), so that what was
protected after that moment can be looked at again.

```python
from datetime import datetime, timezone

from kmipkit import RevocationReason, value_name
from kmipkit.constants import RevocationReasonCode, Tag

stolen = datetime(2026, 11, 28, 18, 30, tzinfo=timezone.utc)
reason = RevocationReason(RevocationReasonCode.KEY_COMPROMISE, "laptop stolen, incident 4711")
client.revoke(key, reason.to_item(), compromise_occurrence_date=int(stolen.timestamp()))

read = client.get_attributes(key, attribute_references=[Tag.STATE, Tag.COMPROMISE_DATE])
state = read.attributes.get(Tag.STATE)
if state is not None:
    print("state:", value_name(Tag.STATE, state.get_enumeration() or 0))  # Compromised
reported = read.attributes.get(Tag.COMPROMISE_DATE)
if reported is not None:
    print("reported:", datetime.fromtimestamp(reported.get_date_time() or 0, timezone.utc))
```

The *Compromise Occurrence Date* goes only with a reason that is a
compromise.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object to revoke. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `revocation_reason` | `Item \| Structure \| None` | *Revocation Reason*. Required in KMIP 2.x. An item with tag `Tag.REVOCATION_REASON`. |
| `compromise_occurrence_date` | `int \| None` | *Compromise Occurrence Date*: when the key was compromised, if that is the reason and it is known; in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the object. |

## What can go wrong

- **The reason is required in 2.x** and optional in 3.0.

## Related

[Deactivate](deactivate.md), [Destroy](destroy.md), [Re-key](re-key.md), [Activate](activate.md).

<!-- /generated -->
