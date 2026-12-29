"""Envelope encryption: seal data here with a key of its own, used once,
that a key of the KMS protects.

The KMS sees 32 bytes per message, never the data, and its key never leaves
it. The context ("table=users;column=iban") is not stored: data opens only
with the context it was sealed with. Many values then share a data key, for
fewer calls to the KMS. Then the KMS key is rotated: a folder of sealed files
moves to a new KMS key with `rewrap_files`. docs/envelope.md says when to use
this, and how.

    python envelope.py
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

from _common import create_aes_key, retire, run, unique_name

from kmipkit import Client, Envelope, Event, Id, Integrity
from kmipkit.constants import CryptographicUsageMask, EventKind


def example(client: Client, key: str | Id) -> None:
    iban = b"ES91 2100 0418 4502 0005 1332"
    context = b"table=users;column=iban"
    with Envelope(key) as envelope:
        # One Encrypt of the KMS: it encrypts the data key, not the data.
        sealed = envelope.seal(client, iban, context)
        # What the sealed data says of itself, without the KMS.
        info = Envelope.info(sealed)
        named = "created here" if info.key == str(key) else info.key
        print(f"{len(iban)} bytes sealed to {len(sealed)}, under the KMS key {named}")

        # One Decrypt of the KMS. The bytearray is the program's to erase.
        opened = envelope.open(client, sealed, context)
        print(f"opened: {opened.decode()}")
        opened[:] = bytes(len(opened))

        # The suite 2: the nonces are made inside the cryptographic module.
        # Any envelope reads both suites. docs/envelope.md says when to use it.
        with Envelope(key).suite(2) as second:
            opened = envelope.open(client, second.seal(client, iban, context), context)
        print(f"with suite 2: {len(opened)} bytes open too")
        opened[:] = bytes(len(opened))

        # With another context it does not open.
        try:
            envelope.open(client, sealed, b"table=users;column=name")
        except Integrity as moved:
            print(f"with another context: {moved.kind.name}")
        else:
            sys.exit("sealed data opened with another context")


def many_values(client: Client, key: str | Id) -> None:
    """A program that seals many values: they share a data key for up to 1000
    values, 16 MiB or 5 minutes, and the keys it opened are kept as long. What
    that costs in safety is in docs/envelope.md."""
    calls = 0

    def count(event: Event) -> None:
        nonlocal calls
        calls += event.kind == EventKind.CALL

    with Envelope(key) as envelope:
        envelope.reuse_data_key(1000, 300).reuse_data_key_bytes(16 * 1024 * 1024)
        envelope.cache_data_keys(100, 300)
        client.set_trace(count)
        for row in range(100):
            # Each value still has its own context, and a key derived for it.
            context = f"users.iban.{row}".encode()
            envelope.open(client, envelope.seal(client, b"ES91 2100 0418", context), context)
        print(f"100 values sealed and opened with {calls} calls to the KMS")
        # When the KMS key is revoked, do not wait the 5 minutes.
        envelope.clear_data_keys()


def rotate_files(client: Client, old: str | Id, new: str | Id) -> None:
    """After a rotation of the KMS key: sealed files move from the `old` key
    to the `new` one, in place. Only the data keys are encrypted again."""
    with tempfile.TemporaryDirectory() as folder:
        files = [Path(folder, "a.sealed"), Path(folder, "b.sealed")]
        with Envelope(old) as sealing:
            for file in files:
                file.write_bytes(sealing.seal(client, b"a backup", b"backups"))

        # The new key seals; the old one is still accepted, to open what it sealed.
        with Envelope(new).accept(old) as envelope:
            report = envelope.rewrap_files(client, files)
            print(f"rewrap_files: {report.rewrapped} rewrapped, {len(report.failed)} failed")
            # A second run (as after a stop) finds by their header that they are done.
            again = envelope.rewrap_files(client, files)
            print(f"again: {again.rewrapped} rewrapped, {again.already} already done")


def kms_key(client: Client, what: str) -> str | Id:
    """An Active AES key that may Encrypt and Decrypt: a KMS key."""
    key = create_aes_key(
        client,
        unique_name(what),
        CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT,
    )
    try:
        client.activate(key)
    except BaseException:
        retire(client, key)
        raise
    return key


def with_key(client: Client) -> None:
    key = kms_key(client, "envelope")
    try:
        example(client, key)
        many_values(client, key)
        new = kms_key(client, "envelope-new")
        try:
            rotate_files(client, key, new)
        finally:
            retire(client, new)
    finally:
        retire(client, key)


if __name__ == "__main__":
    sys.exit(run(with_key))
