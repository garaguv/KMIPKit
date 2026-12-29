# Re-certify (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The server issues a new certificate for the key of an existing one, with
its name, and links each to the other. The old one stays until it is
revoked or expires.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.re_certify` |
| Request | `ReCertifyRequest` |
| Response | `ReCertifyResponse` |

<!-- /generated -->

## Basic example

Renews a certificate: same key, same subject, new dates. `certificate_id` is
the identifier of the one that is going to expire.

```python
from kmipkit import Id


def renew(certificate_id: str | Id) -> str | Id:
    renewed = client.re_certify(unique_identifier=certificate_id)
    print(f"{certificate_id} is replaced by {renewed.unique_identifier}")
    return renewed.unique_identifier
```

The *Name* moves to the new certificate, and the server links the two.

## Advanced example

Renews a certificate with a new PKCS#10 request, to be used from next week,
and finds which one is the current one by following the links to the last.

```python
from datetime import timedelta

from kmipkit import Id, Item
from kmipkit.constants import CertificateRequestType, LinkType


def replacement(identifier: str) -> str | None:
    # Link in 2.0 and 2.1, Replacement Object Link in 3.0.
    wanted = Item.link_tag(LinkType.REPLACEMENT_OBJECT_LINK, client.version)
    read = client.get_attributes(identifier, attribute_references=[wanted])
    for attribute in read.attributes or []:
        link = attribute.as_link()
        if link is not None and link[0] == LinkType.REPLACEMENT_OBJECT_LINK:
            return link[1]
    return None


def newest(identifier: str) -> str:
    seen = {identifier}
    while (following := replacement(identifier)) and following not in seen:
        seen.add(following)
        identifier = following
    return identifier


def renew_next_week(certificate_id: str, request_der: bytes) -> str | Id:
    renewed = client.re_certify(
        unique_identifier=newest(certificate_id),
        certificate_request_type=CertificateRequestType.PKCS_10,
        certificate_request_value=request_der,
        offset=int(timedelta(days=7).total_seconds()),
    )
    return renewed.unique_identifier
```

KMIP says to renew a certificate only once, because its *Name* goes to the
new one: that is why `newest` is called first. Until the *Offset* passes, go
on presenting the old one.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the certificate to renew. Absent, only in KMIP 2.x, means the ID Placeholder. |
| `certificate_request_unique_identifier` | `str \| Id \| None` | *Certificate Request Unique Identifier* of a certificate request object. |
| `certificate_request_type` | `int` | *Certificate Request Type*, if the request carries a certificate request. Values of `CertificateRequestType`; 0 if absent. |
| `certificate_request_value` | `Bytes \| None` | *Certificate Request Value*: the certificate request. |
| `offset` | `int \| None` | *Offset*: seconds between the *Initial Date* and the *Activation Date* of the new certificate. |
| `attributes` | `Attributes \| None` | *Attributes* for the new certificate. |
| `protection_storage_masks` | `Sequence[int] \| None` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **The dates are those of the old one**: without an *Offset* they are copied, and the new certificate may be born expired.
- **Only once for each certificate**: the next time, the one to renew is the new one.
- **A new key needs *Certify***: this keeps the key.

## Related

[Certify](certify.md), [Validate](validate.md), [Re-key Key Pair](re-key-key-pair.md).

<!-- /generated -->
