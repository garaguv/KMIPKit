"""Encrypt and decrypt with a key that never leaves the server.

The program sends the data and gets the ciphertext back; it never sees the
key. This is what a KMS is for: nothing that runs the program can leak the
key, and the server decides who may use it.

    python encrypt.py
"""

from __future__ import annotations

import sys

from _common import create_aes_key, retire, run, unique_name

from kmipkit import Client, CryptographicParameters, Id, Item, KmipError
from kmipkit.constants import (
    BlockCipherMode,
    CryptographicAlgorithm,
    CryptographicUsageMask,
)


def gcm() -> Item:
    """How to encrypt: AES in GCM mode, which also authenticates the data.
    *Cryptographic Parameters* from named fields; `to_item()` gives the item
    the request takes."""
    return CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM,
        iv_length=96,  # in bits
        tag_length=16,  # in bytes: GCM needs both
        cryptographic_algorithm=CryptographicAlgorithm.AES,
        random_iv=True,  # the server makes the IV
    ).to_item()


def example(client: Client, key: str | Id) -> None:
    parameters = gcm()
    plaintext = b"the invoice of March"
    # Data that is authenticated but not encrypted: decrypting with other
    # additional data fails.
    context = b"customer 42"

    # Rust's `client.encrypt(key, plaintext).parameters(...).additional_data(...)`:
    # the arguments of the Rust call in its order, then the fields by name.
    encrypted = client.encrypt(
        key,
        plaintext,
        cryptographic_parameters=parameters,
        authenticated_encryption_additional_data=context,
    )
    # Three things come back, and all three are needed to decrypt: store them
    # together. None of them is secret.
    ciphertext, iv, tag = (
        encrypted.data,
        encrypted.iv_counter_nonce,
        encrypted.authenticated_encryption_tag,
    )
    if ciphertext is None or iv is None or tag is None:
        sys.exit("the server did not return the ciphertext, an IV and a tag")
    print(
        f"{len(plaintext)} bytes encrypted to {len(ciphertext)} "
        f"(IV {len(iv)} bytes, tag {len(tag)} bytes)"
    )

    decrypted = client.decrypt(
        key,
        ciphertext,
        cryptographic_parameters=parameters,
        iv_counter_nonce=iv,
        authenticated_encryption_tag=tag,
        authenticated_encryption_additional_data=context,
    )
    # The plaintext is a secret: a response does not print it (`repr` leaves
    # it out), and the library erased its own copy when it was read.
    if decrypted.data != plaintext:
        sys.exit("the server did not return the plaintext")
    print(f"decrypted: {decrypted.data.decode()}")

    # With another context the server refuses: the data was tampered with.
    try:
        client.decrypt(
            key,
            ciphertext,
            cryptographic_parameters=parameters,
            iv_counter_nonce=iv,
            authenticated_encryption_tag=tag,
            authenticated_encryption_additional_data=b"customer 43",
        )
    except KmipError as refusal:
        print(f"with another context: refused ({refusal.message})")
    else:
        sys.exit("with another context: accepted")


def with_key(client: Client) -> None:
    key = create_aes_key(
        client,
        unique_name("encrypt"),
        CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
    )
    try:
        client.activate(key)
        example(client, key)
    finally:
        retire(client, key)


if __name__ == "__main__":
    sys.exit(run(with_key))
