# Validate (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The request has certificates, or identifiers of those the server holds,
and perhaps a date. The answer has a *Validity Indicator*: valid,
invalid or unknown.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.validate` |
| Request | `ValidateRequest` |
| Response | `ValidateResponse` |

<!-- /generated -->

## Basic example

Asks whether a certificate of the server is valid now.

```python
from kmipkit.constants import ValidityIndicator


def is_valid(certificate_id: str) -> bool:
    answer = client.validate(unique_identifiers=[certificate_id])
    return answer.validity_indicator == ValidityIndicator.VALID
```

## Advanced example

Checks a chain that the server does not have, as it was on the day a
document was signed. The certificates are given as bytes (DER).

```python
from datetime import datetime, timezone
from pathlib import Path

from kmipkit import Certificate
from kmipkit.constants import CertificateType, ValidityIndicator


def chain_was_valid(chain: list[Path], when: datetime) -> bool:
    """`chain` goes from the certificate to its authority."""
    answer = client.validate(
        certificates=[
            Certificate(CertificateType.X_509, path.read_bytes()).to_item() for path in chain
        ],
        validity_date=int(when.timestamp()),
    )
    if answer.validity_indicator == ValidityIndicator.UNKNOWN:
        # Not the same as invalid: the server lacks something to decide.
        raise LookupError("the server cannot tell: is its authority missing from the chain?")
    return answer.validity_indicator == ValidityIndicator.VALID


signed_on = datetime(2025, 6, 30, 12, 0, tzinfo=timezone.utc)
if chain_was_valid([Path("signer.der"), Path("authority.der")], signed_on):
    print("the certificate was valid when the document was signed")
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `certificates` | `Sequence[Item \| Structure] \| None` | *Certificate*: certificates of the chain, given by value. Items with tag `Tag.CERTIFICATE`. |
| `unique_identifiers` | `Sequence[str \| Id] \| None` | *Unique Identifier* of certificates of the chain the server holds. |
| `validity_date` | `int \| None` | *Validity Date*: the instant the chain must be valid at (now, if absent), in seconds since the Unix epoch. |

## The response

| Field | Type | What it is |
|---|---|---|
| `validity_indicator` | `int` | *Validity Indicator*: valid, invalid or unknown. Values of `ValidityIndicator`. |

## What can go wrong

- **Looking only at whether the call failed**: a chain that is not valid is a successful answer that says *Invalid*.
- **The chain is incomplete**: the server answers *Invalid* or *Unknown* if it does not have the authority.

## Related

[Certify](certify.md), [Signature Verify](signature-verify.md).

<!-- /generated -->
