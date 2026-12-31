"""An AES key that two sides have from a KEM: what `Client.encapsulate_aes_key` and
`Client.decapsulate_aes_key`, and those of `AsyncPool`, return. From 2.0.0 on."""

from __future__ import annotations

from ctypes import string_at
from dataclasses import dataclass
from typing import Any, cast

from . import _convert, _ffi
from ._core import Bytes, Call, Id
from .constants import CryptographicUsageMask
from .errors import Left, _lefts

__all__ = ["SharedKey"]


@dataclass(frozen=True, kw_only=True)
class SharedKey:
    """An AES key that the other side can make too.

    Attributes:
        key: The AES key, *Active* and in the server. It is not *Extractable*. Its
            name is random: give it another with *Modify Attribute*.
        encapsulated: What the other side needs to make the same key: it is no
            secret. Empty for who received it.
        kem_key: The key of the KEM that was used, by its identifier.
        left: The shared secret, if it could not be destroyed. Whoever may use it
            can derive this key again: destroy it. Empty: nothing was left.
    """

    key: str | Id
    encapsulated: bytes
    kem_key: str | Id
    left: tuple[Left, ...]

    _C = _ffi.kmip_shared_key

    @classmethod
    def _read(cls, c: Any) -> SharedKey:
        """A copy of a `kmip_shared_key`."""
        return cls(
            key=cast(str | Id, _convert._read_id(c.key)),
            encapsulated=string_at(c.encapsulated.data, c.encapsulated.len)
            if c.encapsulated.len
            else b"",
            kem_key=cast(str | Id, _convert._read_id(c.kem_key)),
            left=_lefts(c.left),
        )


def _to_c(
    kem_key: str | Id,
    what: str,
    encapsulated: Bytes | None,
    asked: tuple[int, Bytes, int | None, Call | None],
) -> tuple[tuple[Any, ...], _convert.Keep]:
    """The arguments of C between the client and the answer, and what keeps them. `asked`:
    the bits, the information, the usage and the call."""
    bits, information, usage, call = asked
    for name, value in (("bits", bits), ("usage", 0 if usage is None else usage)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise TypeError(f"{name} is an int, not {type(value).__name__}")
    if not 0 <= bits < 1 << 31:
        raise ValueError("bits is 128, 192 or 256")
    if usage is None:
        usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    if not 0 < usage < 1 << 32:
        raise ValueError("usage says what the key may be used for")
    keep = _convert.Keep()
    told = keep.data(information, False, "information")
    given: tuple[Any, ...] = (_convert.id_pointer(kem_key, what),)
    if encapsulated is not None:
        sent = keep.data(encapsulated, False, "encapsulated")
        given += (sent.data, sent.len)
    return (
        *given,
        bits,
        told.data,
        told.len,
        int(usage),
        _convert.call_to_c(call, keep),
    ), keep
