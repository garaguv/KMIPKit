# Check (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The request says what the client wants to do: some uses
(*Cryptographic Usage Mask*), an amount (*Usage Limits Count*) or a time
(*Lease Time*). If it is allowed, the server answers with the object's
identifier. If not, it answers with the values that are not.

KMIP means it for a batch, between a *Locate* and a *Get*: if the check
fails, the rest has no object to work on.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.check` |
| Request | `CheckRequest` |
| Response | `CheckResponse` |

<!-- /generated -->

## Basic example

Asks whether a key may encrypt, without encrypting anything.

```python
from kmipkit import ServerError
from kmipkit.constants import CryptographicUsageMask

try:
    answer = client.check(
        unique_identifier=key, cryptographic_usage_mask=CryptographicUsageMask.ENCRYPT
    )
    # A mask in the answer is the use that is denied; one that does not name
    # the key allows nothing.
    allowed = answer.unique_identifier is not None and answer.cryptographic_usage_mask is None
except ServerError as refused:
    print(refused.message)
    allowed = False
print("may encrypt" if allowed else "may not encrypt")
```

## Advanced example

What *Check* was made for: find a key by its name, check it and read it, in
one message. Each request works on the object of the one before
(`Id.placeholder()`). The batch stops at the first failure, so a key that
may not be used is not sent:
Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0
refuse the *Check*. KMIP has another answer for a use that is denied, a
success with the values denied and no identifier, after which the *Get* has
no object to read: look at the answer to the *Check* before using the key.

```python
from kmipkit import Batch, Id
from kmipkit.constants import BatchErrorContinuationOption, CryptographicUsageMask


def key_to_encrypt(name: str) -> bytes | None:
    batch = Batch(client, error_continuation=BatchErrorContinuationOption.STOP)
    located = batch.locate(name=name)
    checked = batch.check(
        unique_identifier=Id.placeholder(),
        cryptographic_usage_mask=CryptographicUsageMask.ENCRYPT,
    )
    fetched = batch.get(Id.placeholder())
    results = client.send_batch(batch)

    found = results.get(located).unique_identifiers or ()
    if len(found) != 1:  # the placeholder is set only if there is exactly one
        print(f"{len(found)} objects have the name {name}")
        return None
    denied = results.error(checked)
    if denied is not None:
        print("the check failed:", denied.message)
        return None
    # Without an error, the answer says what is denied, as in the basic example.
    answer = results.get(checked)
    if answer.unique_identifier is None or answer.cryptographic_usage_mask is not None:
        print("the key may not encrypt")
        return None
    return results.get(fetched).object.key_bytes(client.version)
```

The last line raises an error if the server did not return the key:
`NotPerformed`, if it stopped before it.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object to check. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `usage_limits_count` | `int \| None` | *Usage Limits Count*: the amount of usage the client intends. |
| `cryptographic_usage_mask` | `int \| None` | *Cryptographic Usage Mask*: the uses the client intends. |
| `lease_time` | `int \| None` | *Lease Time* the client wants, in seconds. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the object, if the use is allowed. Absent if it is not: the other fields then say what was denied. |
| `usage_limits_count` | `int \| None` | *Usage Limits Count*: returned if the amount asked for is not available. |
| `cryptographic_usage_mask` | `int \| None` | *Cryptographic Usage Mask*: returned if the uses asked for are not all allowed. |
| `lease_time` | `int \| None` | *Lease Time*: returned if the lease asked for is too long. |

## What can go wrong

- **A denial may come without an error**: look at the fields of the answer. One that repeats a value of the request is saying no to it.
- **A refusal instead**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse the operation (*Incompatible Cryptographic Usage Mask*) instead of answering with the values.
- **It reserves nothing**: what was allowed may not be a moment later. *Get Usage Allocation* reserves.

## Related

[Get Usage Allocation](get-usage-allocation.md), [Obtain Lease](obtain-lease.md), [Locate](locate.md), [Get](get.md).

<!-- /generated -->
