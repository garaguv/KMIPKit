"""The key of a tape, as the *Tape Library Client* profile of KMIP asks: made with
the barcode of the cartridge and with the bytes (the KAD) by which the tape names
it, and found again with what the tape says (docs/tape.md). From 1.6.0 on.

    python examples/tape_key.py
"""

from __future__ import annotations

import sys

from _common import retire, run, unique_name

from kmipkit import Client, tape
from kmipkit.constants import CryptographicUsageMask, KeyPurpose, ObjectType, Tag, TapeFormat


def find(client: Client, kad: bytes) -> None:
    """The tape is back in the drive: which is its key?"""
    print("key identifier:", tape.key_identifier(TapeFormat.LTO6, kad, b""))
    # By the KAD, never by the barcode: two keys can have the same.
    wanted = tape.attributes_to_locate(TapeFormat.LTO6, kad, b"")
    wanted.add_enumeration(Tag.OBJECT_TYPE, ObjectType.SYMMETRIC_KEY)
    keys = client.locate(attributes=wanted).unique_identifiers or ()
    if len(keys) != 1:
        raise RuntimeError(f"{len(keys)} keys for this tape, and not one")
    got = client.get(keys[0])
    # `got.object.key_bytes(client.version)` is the key, in bytes that Python cannot erase.
    length = got.object.find(Tag.CRYPTOGRAPHIC_LENGTH) if got.object is not None else None
    print(f"found the key of the tape: {length.value if length is not None else '?'} bits")


def example(client: Client) -> None:
    # The program chooses it, writes it on the tape and never repeats it: at most
    # 32 bytes of unauthenticated KAD and 60 of authenticated in LTO-6.
    # This one is new for each process only: enough here, where its key is destroyed.
    kad = unique_name("tape").encode()
    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    named = tape.attributes_to_create(TapeFormat.LTO6, kad, b"", "XXA012L6")
    key = client.create_aes_key(
        256, KeyPurpose.ENCRYPT, usage=usage, attributes=named
    ).unique_identifier
    try:
        find(client, kad)
    finally:
        retire(client, key)


if __name__ == "__main__":
    sys.exit(run(example))
