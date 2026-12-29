"""The attributes of the keys of tapes, as the *Tape Library Client* profile of
KMIP writes them: the barcode of a tape in an *Alternative Name*, and its *Key
Associated Data* (KAD), the bytes by which its key is found, in an *Application
Specific Information*. From 1.6.0 on (of the package and of the library).

    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    named = tape.attributes_to_create(TapeFormat.LTO6, kad, b"", "XXA012L6")
    made = client.create_aes_key(256, usage=usage, attributes=named)

    # Later, with the KAD that was read from the tape:
    wanted = tape.attributes_to_locate(TapeFormat.LTO6, kad, b"")
    found = client.locate(attributes=wanted)

Nothing here asks the KMS. docs/tape.md says what is left to the program.
"""

from __future__ import annotations

from ctypes import byref, c_uint32, c_void_p

from . import _library
from ._life import received, taken
from ._values import buffer, number, text
from .attributes import Attributes
from .constants import TapeFormat
from .errors import check
from .item import _take_string

__all__ = ["attributes_to_create", "attributes_to_locate", "key_identifier"]


def key_identifier(
    format: TapeFormat | int,
    unauthenticated_kad: bytes | bytearray | memoryview,
    authenticated_kad: bytes | bytearray | memoryview,
) -> str:
    """The key identifier of a tape: its KAD as a text, two hexadecimal digits in
    upper case for each byte, first those of the unauthenticated KAD and then
    those of the authenticated one. It is the *Application Data* of the key.

    Give each KAD with the length it has on the tape, not filled up to its
    maximum: other bytes are another key. One of the two can be empty. A KAD
    longer than the format allows, and both empty, raise
    `kmipkit.InvalidArgument`."""
    lib = _library.lib()
    which = number(format, c_uint32, "format")
    u, ul = buffer(unauthenticated_kad, "unauthenticated_kad")
    a, al = buffer(authenticated_kad, "authenticated_kad")
    error = c_void_p()
    with received(lib.kmip_string_free) as out:
        check(lib.kmip_tape_key_identifier(which, u, ul, a, al, byref(out), byref(error)), error)
        identifier = _take_string(taken(out))
    assert identifier is not None
    return identifier


def attributes_to_create(
    format: TapeFormat | int,
    unauthenticated_kad: bytes | bytearray | memoryview,
    authenticated_kad: bytes | bytearray | memoryview,
    barcode: str,
) -> Attributes:
    """The attributes that the *Create*, or the *Register*, of the key of a tape
    needs: the *Alternative Name* with the `barcode`, and that of
    `attributes_to_locate`. The algorithm, the length, the usage and a name are
    for the program to give. What `key_identifier` refuses, and an empty barcode,
    raise `kmipkit.InvalidArgument`."""
    lib = _library.lib()
    which = number(format, c_uint32, "format")
    u, ul = buffer(unauthenticated_kad, "unauthenticated_kad")
    a, al = buffer(authenticated_kad, "authenticated_kad")
    name = text(barcode, "barcode")
    made, error = Attributes(), c_void_p()
    check(
        lib.kmip_tape_attributes_to_create(which, u, ul, a, al, name, made._handle, byref(error)),
        error,
    )
    return made


def attributes_to_locate(
    format: TapeFormat | int,
    unauthenticated_kad: bytes | bytearray | memoryview,
    authenticated_kad: bytes | bytearray | memoryview,
) -> Attributes:
    """The attributes that the *Locate* of the key of a tape needs: only the
    *Application Specific Information*. The barcode is not one of them: the
    profile forbids to look for the key by it, since two keys can have the same.
    What `key_identifier` refuses raises `kmipkit.InvalidArgument`."""
    lib = _library.lib()
    which = number(format, c_uint32, "format")
    u, ul = buffer(unauthenticated_kad, "unauthenticated_kad")
    a, al = buffer(authenticated_kad, "authenticated_kad")
    made, error = Attributes(), c_void_p()
    check(
        lib.kmip_tape_attributes_to_locate(which, u, ul, a, al, made._handle, byref(error)),
        error,
    )
    return made
