"""Change the key under encrypted data without the plaintext reaching the
program: one batch that decrypts with the old key and encrypts with the new
one, on the server.

The *Decrypt* is marked *Ephemeral* (`batch.ephemeral(receipt)`): the
server keeps its output instead of returning it, and the *Encrypt* after it
in the batch names that output instead of bytes
(`DataSource.output_of(Data.DECRYPT)`). What comes back is only the new
ciphertext. This is how data moves to a new key, or a new algorithm,
without the plaintext ever travelling.

    python reencrypt.py
"""

from __future__ import annotations

import sys

from _common import create_aes_key, retire, run, unique_name

from kmipkit import Client, CryptographicParameters, DataSource, Id
from kmipkit.constants import BlockCipherMode, CryptographicUsageMask, Data


def new_key(client: Client, what: str) -> str | Id:
    """An active AES key that encrypts and decrypts."""
    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    key = create_aes_key(client, unique_name(what), usage)
    try:
        client.activate(key)
    except BaseException:
        retire(client, key)
        raise
    return key


def example(client: Client) -> None:
    old = new_key(client, "reencrypt-old")
    new = None
    try:
        new = new_key(client, "reencrypt-new")
        reencrypt(client, old, new)
    finally:
        retire(client, old)
        retire(client, new)


def reencrypt(client: Client, old: str | Id, new: str | Id) -> None:
    # 1. Data encrypted some time ago with the old key: what a program has
    #    stored.
    plaintext = b"the payroll of December"
    gcm = CryptographicParameters(
        block_cipher_mode=BlockCipherMode.GCM,
        iv_length=96,  # in bits
        tag_length=16,  # in bytes: GCM needs both
        random_iv=True,  # the server makes the IV
    ).to_item()
    stored = client.encrypt(old, plaintext, cryptographic_parameters=gcm)
    if stored.data is None:
        raise SystemExit("the server encrypted nothing")

    # 2. One message: decrypt with the old key, and encrypt with the new one
    #    what that decrypt produced. `DataSource.output_of(Data.DECRYPT)`
    #    names the output of the last Decrypt of the batch instead of bytes.
    #    The IV and the tag the server chose (AES-GCM has both) go back with
    #    the ciphertext.
    # [batch]
    batch = client.batch()
    decrypted = batch.decrypt(
        old,
        stored.data,
        cryptographic_parameters=gcm,
        iv_counter_nonce=stored.iv_counter_nonce,
        authenticated_encryption_tag=stored.authenticated_encryption_tag,
    )
    encrypted = batch.encrypt(new, DataSource.output_of(Data.DECRYPT), cryptographic_parameters=gcm)
    # The plaintext stays on the server: the answer to the decrypt has no
    # data.
    batch.ephemeral(decrypted)
    results = client.send_batch(batch)
    # [/batch]

    if results.get(decrypted).data is not None:
        raise SystemExit("the server does not keep the plaintext to itself")
    print("the plaintext came back: false")
    # What decrypting it needs is kept: the ciphertext, its IV and its tag.
    rewrapped = results.get(encrypted)
    if rewrapped.data is None:
        raise SystemExit("the server encrypted nothing")
    print(f"encrypted again with the new key: {len(rewrapped.data)} bytes")

    # 3. The new ciphertext opens with the new key; the old key can now be
    #    retired.
    opened = client.decrypt(
        new,
        rewrapped.data,
        cryptographic_parameters=gcm,
        iv_counter_nonce=rewrapped.iv_counter_nonce,
        authenticated_encryption_tag=rewrapped.authenticated_encryption_tag,
    ).data
    if opened != plaintext:
        raise SystemExit("the new key does not give the plaintext back")
    print(f"the new key opens it: {opened.decode()}")


if __name__ == "__main__":
    sys.exit(run(example))
