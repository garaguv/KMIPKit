"""Sign with a private key that never leaves the server, and verify the
signature.

    python sign.py
"""

from __future__ import annotations

import sys

from _common import retire, run

from kmipkit import Client, CryptographicParameters, Id, Item
from kmipkit.constants import (
    CryptographicAlgorithm,
    CryptographicUsageMask,
    HashingAlgorithm,
    MaskGenerator,
    PaddingMethod,
    ValidityIndicator,
)


def pss() -> Item:
    """RSASSA-PSS with SHA-256. Saying it in every request, instead of
    relying on what the server does by default, gives the same signature
    scheme on every server."""
    return CryptographicParameters(
        padding_method=PaddingMethod.PSS,
        hashing_algorithm=HashingAlgorithm.SHA_256,
        salt_length=32,  # that of the digest
        mask_generator=MaskGenerator.MGF1,
        mask_generator_hashing_algorithm=HashingAlgorithm.SHA_256,
        cryptographic_algorithm=CryptographicAlgorithm.RSA,
    ).to_item()


def verify(
    client: Client, public_key: str | Id, parameters: Item, data: bytes, signature: bytes
) -> bool:
    """Whether `signature` is the signature of `data`, as the server says."""
    verified = client.signature_verify(
        public_key, data, signature, cryptographic_parameters=parameters
    )
    return verified.validity_indicator == ValidityIndicator.VALID


def example(client: Client, private_key: str | Id, public_key: str | Id) -> None:
    client.activate(private_key)
    client.activate(public_key)
    parameters = pss()
    document = b"pay 100 to Ana"

    signed = client.sign(private_key, document, cryptographic_parameters=parameters)
    if signed.signature_data is None:
        sys.exit("the server did not return the signature")
    print(f"signature of {len(signed.signature_data)} bytes")

    # Anyone with the public key can verify: here the server does. (The
    # public key can also be fetched with `get` and used locally.)
    valid = verify(client, public_key, parameters, document, signed.signature_data)
    print(f"the document: valid = {str(valid).lower()}")
    valid = verify(client, public_key, parameters, b"pay 900 to Ana", signed.signature_data)
    print(f"another document: valid = {str(valid).lower()}")


def with_key_pair(client: Client) -> None:
    # A key pair is two objects: the private key signs, the public key
    # verifies. The algorithm and the length are for both; each key gets its
    # own usage mask, `usage=(private, public)`: Rust's
    # `client.create_key_pair(Rsa, 2048).usage(SIGN, VERIFY)`.
    pair = client.create_key_pair(
        CryptographicAlgorithm.RSA,
        2048,
        usage=(CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY),
    )
    private_key = pair.private_key_unique_identifier
    public_key = pair.public_key_unique_identifier
    try:
        example(client, private_key, public_key)
    finally:
        retire(client, private_key)
        retire(client, public_key)


if __name__ == "__main__":
    sys.exit(run(with_key_pair))
