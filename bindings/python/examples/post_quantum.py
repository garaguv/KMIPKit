"""Post-quantum keys that never leave the server: sign and verify with
ML-DSA, and agree on an AES key with ML-KEM.

It needs a KMIP 3.0 server: KMIP 2.x has neither these algorithms nor
*Encapsulate* and *Decapsulate*, and the library then refuses the first
request without sending it. From 1.2.0 on.

    python post_quantum.py
"""

from __future__ import annotations

import sys
import time

from _common import retire, run

from kmipkit import Attributes, Client, CryptographicParameters, Id, Item
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    DerivationMethod,
    HashingAlgorithm,
    KemAlgorithm,
    ObjectType,
    Tag,
    ValidityIndicator,
)
from kmipkit.operations import CreateKeyPairRequest

#: How the AES key comes from the secret: HKDF (RFC 5869), as is usual with ML-KEM. For a
#: server without it, another that derives from a *Secret Data*, such as HMAC: both sides
#: use the same one.
DERIVATION = DerivationMethod.HKDF


def active_pair(
    client: Client, algorithm: int, private_usage: int, public_usage: int, made: list[str | Id]
) -> tuple[str | Id, str | Id]:
    """A new key pair, Active: its private key and its public key.

    The algorithm says the parameter set, which fixes the sizes: there is no
    *Cryptographic Length* to give, so the request is written with its
    fields, and not with `client.create_key_pair(algorithm, length, purpose)`."""
    pair = client.send(
        CreateKeyPairRequest(
            common_attributes=Attributes().add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, algorithm),
            private_key_attributes=Attributes().add_usage(private_usage),
            public_key_attributes=Attributes().add_usage(public_usage),
        )
    )
    private_key = pair.private_key_unique_identifier
    public_key = pair.public_key_unique_identifier
    made += [private_key, public_key]
    client.activate(private_key)
    client.activate(public_key)
    return private_key, public_key


def signatures(client: Client, made: list[str | Id]) -> None:
    """ML-DSA (FIPS 204): the private key signs, the public key verifies."""
    private_key, public_key = active_pair(
        client,
        CryptographicAlgorithm.ML_DSA_65,
        CryptographicUsageMask.SIGN,
        CryptographicUsageMask.VERIFY,
        made,
    )
    document = b"pay 100 to Ana"
    signature = client.sign(private_key, document).signature_data
    if signature is None:
        sys.exit("the server did not return the signature")
    print(f"ML-DSA-65: a signature of {len(signature)} bytes")

    for what, data in (("the document", document), ("an altered document", b"pay 900 to Ana")):
        verified = client.signature_verify(public_key, data, signature)
        valid = verified.validity_indicator == ValidityIndicator.VALID
        print(f"{what}: valid = {str(valid).lower()}")


def key_agreement(client: Client, made: list[str | Id]) -> None:
    """ML-KEM (FIPS 203): the sender, with the public key, and the receiver,
    with the private key, end with the same secret, and an AES key from it.
    Here one program is both."""
    private_key, public_key = active_pair(
        client,
        CryptographicAlgorithm.ML_KEM_768,
        CryptographicUsageMask.KEY_AGREEMENT,
        CryptographicUsageMask.KEY_AGREEMENT,
        made,
    )

    # The secret is a Secret Data object that other keys are derived from.
    kem = CryptographicParameters(kem_algorithm=KemAlgorithm.MLKEM).to_item()
    attributes = (
        Attributes()
        .add_usage(CryptographicUsageMask.DERIVE_KEY)
        .add_date_time(Tag.ACTIVATION_DATE, int(time.time()))
    )

    sent = client.encapsulate(
        unique_identifier=public_key, cryptographic_parameters=kem, attributes=attributes
    )
    made.append(sent.unique_identifier)
    print(f"ML-KEM-768: {len(sent.data)} bytes to send")

    # Only `sent.data` travels from one to the other.
    received = client.decapsulate(
        unique_identifier=private_key,
        data=sent.data,
        cryptographic_parameters=kem,
        attributes=attributes,
    )
    made.append(received.unique_identifier)

    sender_key = aes_key(client, sent.unique_identifier, made)
    receiver_key = aes_key(client, received.unique_identifier, made)

    # AES-GCM decrypts only with the key it was encrypted with. That is also
    # the check that both have the same secret: ML-KEM gives no error, but
    # another secret, when what was sent arrives changed.
    gcm = CryptographicParameters(
        cryptographic_algorithm=CryptographicAlgorithm.AES,
        block_cipher_mode=BlockCipherMode.GCM,
        iv_length=96,  # in bits
        tag_length=16,  # in bytes: GCM needs both
        random_iv=True,  # the server makes the IV
    ).to_item()
    encrypted = client.encrypt(sender_key, b"hello, receiver", cryptographic_parameters=gcm)
    if encrypted.data is None:
        sys.exit("the server did not return the ciphertext")
    decrypted = client.decrypt(
        receiver_key,
        encrypted.data,
        cryptographic_parameters=gcm,
        iv_counter_nonce=encrypted.iv_counter_nonce,
        authenticated_encryption_tag=encrypted.authenticated_encryption_tag,
    )
    if decrypted.data is None:
        sys.exit("the server did not return the plaintext")
    print(f"the receiver reads: {decrypted.data.decode()}")


def aes_key(client: Client, secret: str | Id, made: list[str | Id]) -> str | Id:
    """An AES-256 key derived from a shared secret with `DERIVATION` and SHA-256.
    The same secret and the same *Derivation Data* give the same key on both
    sides."""
    derived = client.derive_key(
        object_type=ObjectType.SYMMETRIC_KEY,
        unique_identifiers=[secret],
        derivation_method=DERIVATION,
        derivation_parameters=Item.structure(
            Tag.DERIVATION_PARAMETERS,
            CryptographicParameters(hashing_algorithm=HashingAlgorithm.SHA_256).to_item(),
            Item.bytes(Tag.DERIVATION_DATA, b"kmipkit example, messages"),
        ),
        attributes=Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256)
        .add_usage(CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT)
        .add_date_time(Tag.ACTIVATION_DATE, int(time.time())),
    )
    made.append(derived.unique_identifier)
    return made[-1]


def example(client: Client) -> None:
    # What was made, to remove it at the end whatever happens.
    made: list[str | Id] = []
    try:
        signatures(client, made)
        key_agreement(client, made)
    finally:
        for identifier in reversed(made):
            retire(client, identifier)


if __name__ == "__main__":
    sys.exit(run(example))
