"""Have the server issue an X.509 certificate for a key pair it holds, and
write it as PEM.

    python certificate.py
    KMIP_PROFILE="Cosmian KMS 5.30.0" python certificate.py

The first form is KMIP and nothing else. With the profile of Cosmian KMS,
which reads the subject only from a structure of its own, the example sends
that structure instead: it shows how a
vendor's extension is used (`kmipkit.vendors`) with the same methods as
everything else.
"""

from __future__ import annotations

import base64
import sys
import textwrap

from _common import options, retire, run, unique_name

from kmipkit import Attributes, Client, Id, Item
from kmipkit.constants import (
    CertificateType,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    KeyPurpose,
    ObjectType,
    Tag,
)
from kmipkit.vendors import Cosmian


def for_cosmian() -> bool:
    """Whether the profile the environment names (KMIP_PROFILE) is Cosmian KMS's."""
    profile = options().profile
    return profile is not None and profile.product.lower() == "cosmian kms"


def cosmian_subject(common_name: str) -> Item:
    """The subject as Cosmian KMS 5.30.0 reads it: its own *Certificate
    Attributes* structure, which `kmipkit.vendors` builds from named fields
    (every field is sent, the empty ones too)."""
    subject = Cosmian.CertificateAttributes(
        subject_cn=common_name, subject_o="Example", subject_c="ES"
    )
    return subject.to_item()


def print_pem(der: bytes) -> None:
    """Writes DER bytes as a PEM certificate."""
    print("-----BEGIN CERTIFICATE-----")
    print("\n".join(textwrap.wrap(base64.b64encode(der).decode(), 64)))
    print("-----END CERTIFICATE-----")


def example(client: Client, private_key: str | Id, public_key: str | Id) -> str | Id:
    """Gives the identifier of what was issued."""
    client.activate(private_key)
    client.activate(public_key)
    common_name = unique_name("certificate")

    # Certify the public key. The request names no authority, and KMIP leaves
    # to the server which one signs then. Cosmian KMS 5.30.0 signs with the
    # private key of the same pair (self-signed), which is why that key was
    # made with Certificate Sign.
    if for_cosmian():
        # A vendor's attribute goes in the list as the item it is.
        attributes = Attributes().add_item(cosmian_subject(common_name))
    else:
        # KMIP 2.x: the subject is one attribute per field.
        attributes = (
            Attributes()
            .add_enumeration(Tag.CERTIFICATE_TYPE, CertificateType.X_509)
            .add_text(Tag.CERTIFICATE_SUBJECT_CN, common_name)
            .add_text(Tag.CERTIFICATE_SUBJECT_O, "Example")
            .add_text(Tag.CERTIFICATE_SUBJECT_C, "ES")
        )
    certified = client.certify(public_key, attributes=attributes)
    certificate = certified.unique_identifier
    print(f"issued certificate {certificate}")
    return certificate


def show(client: Client, certificate: str | Id) -> None:
    # A certificate is a managed object like a key: Get returns it, in DER.
    got = client.get(certificate)
    if got.object_type != ObjectType.CERTIFICATE:
        sys.exit(f"{certificate} is not a certificate")
    value = got.object.child(Tag.CERTIFICATE_VALUE)
    print_pem(value.get_bytes() or b"" if value is not None else b"")


def with_key_pair(client: Client) -> None:
    # The private key may sign certificates (CERTIFICATE_SIGN); the public
    # key is the one certified.
    pair = client.create_key_pair(
        CryptographicAlgorithm.RSA,
        2048,
        KeyPurpose.SIGN,
        usage=(
            CryptographicUsageMask.SIGN | CryptographicUsageMask.CERTIFICATE_SIGN,
            CryptographicUsageMask.VERIFY,
        ),
    )
    private_key = pair.private_key_unique_identifier
    public_key = pair.public_key_unique_identifier
    certificate: str | Id | None = None
    try:
        certificate = example(client, private_key, public_key)
        show(client, certificate)
    finally:
        retire(client, certificate)
        retire(client, private_key)
        retire(client, public_key)


if __name__ == "__main__":
    sys.exit(run(with_key_pair))
