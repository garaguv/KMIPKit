# Certify (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The server signs a certificate and stores it; who signs is the server's
to say. The request names a public key of the server or brings a
certificate request (PKCS#10) made elsewhere. The certificate is then
read with *Get*.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.certify` |
| Request | `CertifyRequest` |
| Response | `CertifyResponse` |

<!-- /generated -->

## Basic example

Asks for a certificate for a public key of the server, and reads it. The
subject goes in the attributes.

```python
from kmipkit import Attributes
from kmipkit.constants import CertificateType, Tag

subject = (
    Attributes()
    .add_enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
    .add_text(Tag.CERTIFICATE_SUBJECT_CN, "orders.example.com")
    .add_text(Tag.CERTIFICATE_SUBJECT_O, "Example")
)
certified = client.certify(public_key, attributes=subject)

certificate = client.get(certified.unique_identifier).object
value = certificate.child(Tag.CERTIFICATE_VALUE)
der = (value.get_bytes() if value is not None else None) or b""
print(certified.unique_identifier, len(der), "bytes of DER")
```

## Advanced example

Issues a certificate for a key that is not on the server, from a PKCS#10
request (DER) made by another program. It is signed by the authority whose
private key is `authority`, and it starts tomorrow and lasts 90 days.

```python
import time
from pathlib import Path

from kmipkit import Attributes, Id, Item
from kmipkit.constants import CertificateRequestType, LinkType, Tag

DAY = 24 * 60 * 60


def issue(request_file: Path, authority: str, days: int = 90) -> str | Id:
    # Link in 2.0 and 2.1, Private Key Link in 3.0.
    issuer = Item.link(LinkType.PRIVATE_KEY_LINK, authority, client.version)
    start = int(time.time()) + DAY
    certified = client.certify(
        None,  # no public key of the server: it is in the request
        certificate_request_type=CertificateRequestType.PKCS_10,
        certificate_request_value=request_file.read_bytes(),
        attributes=Attributes(issuer)
        .add_date_time(Tag.ACTIVATION_DATE, start)
        .add_date_time(Tag.DEACTIVATION_DATE, start + days * DAY),
    )
    return certified.unique_identifier


print("issued:", issue(Path("partner.csr"), private_key))
```

Servers differ in how they choose the issuer and the dates of the
certificate. Read it after issuing it, and look in the documentation of the
server ([vendors](../vendors.md)).

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the public key or of the certificate request object to certify. If absent, the ID Placeholder is used. |
| `certificate_request_type` | `int` | *Certificate Request Type*, if the request carries a certificate request. Values of `CertificateRequestType`; 0 if absent. |
| `certificate_request_value` | `Bytes \| None` | *Certificate Request Value*: the certificate request. |
| `attributes` | `Attributes \| None` | *Attributes* for the new certificate. |
| `protection_storage_masks` | `Sequence[int] \| None` | *Protection Storage Masks*: the acceptable ways of protecting the new object in storage, any of which the server may use. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the new certificate. |

## What can go wrong

- **No authority is configured** in the server, or this client may not use it.
- **The subject is missing**: without a certificate request, it goes in the attributes. Eviden KMS (formerly Cosmian KMS) 5.30.0 reads it only from a structure of its own.
- **The request and the attributes disagree**: the certificate request wins.

## Related

[Re-certify](re-certify.md), [Get](get.md), [Validate](validate.md), [Create Key Pair](create-key-pair.md).

<!-- /generated -->
