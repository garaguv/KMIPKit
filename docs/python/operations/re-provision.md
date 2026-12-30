# Re-Provision (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

The client asks, over a connection made with its current certificate, for
the one it will use from now on. It sends a certificate request to be
signed, or a certificate it already has, or nothing: then the server
makes the key too, and its private key is read with *Get*.

> [!WARNING]
> **The old certificate stops working**, for every program that uses it: the new
> one, with its key, has to be stored before closing the connection.

| | |
|---|---|
| KMIP | 2.0, 2.1, 3.0 |
| Call | `client.re_provision` |
| Request | `ReProvisionRequest` |
| Response | `ReProvisionResponse` |

<!-- /generated -->

## Basic example

Asks the server for a new certificate for this client, from a PKCS#10
request (`certificate_request`, in DER).

```python
from kmipkit import Item
from kmipkit.constants import CertificateRequestType, Tag

request = Item.structure(
    Tag.CERTIFICATE_REQUEST,
    Item.enumeration(Tag.CERTIFICATE_REQUEST_TYPE, CertificateRequestType.PKCS_10),
    Item.bytes(Tag.CERTIFICATE_REQUEST_VALUE, certificate_request),
)
answer = client.re_provision(certificate_request=request)
print("the new certificate is", answer.unique_identifier)
```

From this moment the old certificate is not valid for the server. Read the
new one with [*Get*](get.md) on this same connection, before closing it. If
the server refuses that too, somebody else has to read it, or use the way
below.

## Advanced example

Changes the certificate of a client for one that an authority of yours has
already issued. The program has the new file before it starts, so it does
not have to read it from the server, and it closes the old connection only
when another one works with the new certificate: the old certificate stops
working once the server has answered, so that connection is the only way
back in until the new one works.

```python
import dataclasses
import ssl
from pathlib import Path

from kmipkit import Certificate, Client, KmipError, Options
from kmipkit.constants import CertificateType


def change_certificate(settings: Options, new_certificate: Path, new_key: Path) -> Options:
    """The options to connect with from now on."""
    der = ssl.PEM_cert_to_DER_cert(new_certificate.read_text())
    renewed = dataclasses.replace(settings, certificate_file=new_certificate, key_file=new_key)
    with Client(settings) as current:
        answer = current.re_provision(certificate=Certificate(CertificateType.X_509, der).to_item())
        print("registered as", answer.unique_identifier)
        try:
            with Client(renewed) as check:
                check.query()  # a request that the server has to authorize
        except KmipError as error:
            raise RuntimeError("the new certificate does not work: keep both") from error
    return renewed


new_options = change_certificate(options, Path("client-2027.pem"), Path("client-2027.key"))
```

Save the names of the new files where the program reads them, so that the
next start uses them.

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `certificate_request` | `Item \| None` | *Certificate Request* for the server to sign. An item with tag `Tag.CERTIFICATE_REQUEST`. |
| `certificate` | `Item \| None` | *Certificate* to replace the current one with. An item with tag `Tag.CERTIFICATE`. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id \| None` | *Unique Identifier* of the certificate or private key. |

## What can go wrong

- **It is too late**: KMIP has it refused when the current certificate was revoked or compromised, and asks for the same when it has expired.
- **Few servers have it**: Eviden KMS (formerly Cosmian KMS) 5.30.0, Utimaco ESKM 8.54.9 and PQCToday KMIP 0.17.0 refuse it. It was not tried against keytend-kmip-server nor PyKMIP.

## Related

[Certify](certify.md), [Get](get.md).

<!-- /generated -->
