"""A certificate request and a certificate, each signed with a private key that
never leaves the KMS, by the package `cryptography`.

It needs `pip install 'kmipkit[cryptography]'`. A TLS server is not here because
the module `ssl` does not take such a key: docs/python/platform-keys.md says what
to use. From 1.3.0 on.

    python signing_key.py
"""

from __future__ import annotations

import datetime
import sys

from _common import options, retire, run
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ec import EllipticCurvePrivateKey

from kmipkit import Attributes, Client, CryptographicDomainParameters, Pool
from kmipkit.constants import CryptographicAlgorithm, CryptographicUsageMask, RecommendedCurve
from kmipkit.cryptography import private_key


def name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, common_name)])


def certify(web: EllipticCurvePrivateKey, authority: EllipticCurvePrivateKey) -> None:
    names = x509.SubjectAlternativeName([x509.DNSName("web.example.com")])
    request = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(name("web.example.com"))
        .add_extension(names, critical=False)
        .sign(web, hashes.SHA256())
    )
    print(f"a request for {request.subject.rfc4514_string()}")

    # The authority: its key is in the KMS too.
    if not request.is_signature_valid:
        raise ValueError("whoever sent the request does not have the key")
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(request.subject)
        .issuer_name(name("Example CA"))
        .public_key(request.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=90))
        .add_extension(names, critical=False)
        .sign(authority, hashes.SHA256())
    )
    subject, issuer = certificate.subject, certificate.issuer
    print(f"a certificate of {subject.rfc4514_string()}, issued by {issuer.rfc4514_string()}")


def example(client: Client) -> None:
    made: list[str] = []
    try:
        with Pool(options(), 2) as pool:
            keys = []
            for _ in ("the web server", "the authority"):
                # A real program has the identifiers of its keys in its settings.
                curve = CryptographicDomainParameters(recommended_curve=RecommendedCurve.P_256)
                pair = client.create_key_pair(
                    CryptographicAlgorithm.EC,
                    256,
                    common_attributes=Attributes(curve.to_item()),
                    usage=(CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY),
                )
                private = str(pair.private_key_unique_identifier)
                public = str(pair.public_key_unique_identifier)
                made += [private, public]
                client.activate(private)
                key = private_key(pool, private, public)
                assert isinstance(key, EllipticCurvePrivateKey)
                keys.append(key)
            certify(*keys)
    finally:
        for identifier in made:
            retire(client, identifier)


if __name__ == "__main__":
    sys.exit(run(example))
