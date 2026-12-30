# Create Credential (Python)

<!-- generated: about -->

Part of the [Python guide](../../python.md): [every operation](../operations.md).

A password, a certificate or another credential, as an object a user is
linked to. It is new in KMIP 3.0.

| | |
|---|---|
| KMIP | 3.0 |
| Call | `client.create_credential` |
| Request | `CreateCredentialRequest` |
| Response | `CreateCredentialResponse` |

<!-- /generated -->

## Basic example

Creates a password for a user. The program reads it from the environment, so
it is not written in the code.

```python
import os

from kmipkit import Item
from kmipkit.constants import CredentialType, Tag

password = os.environ["NEW_USER_PASSWORD"]
created = client.create_credential(
    credential_type=CredentialType.PASSWORD,
    credential=Item.structure(Tag.PASSWORD_CREDENTIAL, Item.text(Tag.PASSWORD, password)),
)
print("credential:", created.unique_identifier)
```

## Advanced example

Creates the credential of a service that enters with a TLS certificate, and
gives it to the user of that service. There is no secret to keep or to send:
the certificate is public.

```python
import ssl
from pathlib import Path

from kmipkit import Attributes, Certificate, Id, Item
from kmipkit.constants import CertificateType, CredentialType, Tag


def user_with_certificate(name: str, certificate_file: Path) -> str | Id:
    der = ssl.PEM_cert_to_DER_cert(certificate_file.read_text())
    credential = client.create_credential(
        credential_type=CredentialType.CERTIFICATE,
        credential=Certificate(CertificateType.X_509, der).to_item(),
        attributes=Attributes().add_name(f"{name}-certificate"),
    )
    user = client.create_user(
        attributes=Attributes()
        .add_name(name)
        .add_item(Item.reference(Tag.CREDENTIAL_LINK, str(credential.unique_identifier)))
    )
    return user.unique_identifier


print("user:", user_with_certificate("backup-service", Path("backup-service.pem")))
```

<!-- generated: reference -->

## The request

| Field | Type | What it is |
|---|---|---|
| `credential_type` | `int` | **Required.** *Credential Type* of the credential. Values of `CredentialType`. |
| `attributes` | `Attributes \| None` | *Attributes* to give the new object. |
| `credential` | `Item \| Structure \| None` | **Required.** The credential: a *Password Credential*, *Device Credential*, *Hashed Password Credential*, *OTP Credential* or *Certificate*. An item whose tag is the type of the object. |

## The response

| Field | Type | What it is |
|---|---|---|
| `unique_identifier` | `str \| Id` | *Unique Identifier* of the new object. |

## What can go wrong

- **The connection is in 2.0 or 2.1**: the library refuses it before sending anything.
- **The server refuses**: making credentials is for administrators.
- **The type and the credential have to agree**: the *Credential Type* says which structure follows.

## Related

[Create User](create-user.md), [Create Group](create-group.md), [Login](login.md).

<!-- /generated -->
