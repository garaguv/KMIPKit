"""What is given to the library, checked before it crosses.

C would take a number out of range modulo 2**n, a text with a zero byte cut
short at it, `True` for any non-empty string and an `int` given as bytes as
that many zero bytes. Each value is checked against the C type it becomes,
and a mistake is a `TypeError` or `ValueError` that names the field.
"""

from __future__ import annotations

import contextlib
import math
from ctypes import (
    Array,
    addressof,
    c_bool,
    c_int32,
    c_int64,
    c_size_t,
    c_uint8,
    c_uint16,
    c_uint32,
    c_uint64,
    memset,
    sizeof,
)
from datetime import timedelta
from typing import Any, TypeAlias

_RANGES: dict[Any, tuple[int, int]] = {
    c_int32: (-(2**31), 2**31 - 1),
    c_int64: (-(2**63), 2**63 - 1),
    c_uint16: (0, 2**16 - 1),
    c_uint32: (0, 2**32 - 1),
    c_uint64: (0, 2**64 - 1),
    c_size_t: (0, 2 ** (8 * sizeof(c_size_t)) - 1),
}

BYTES = (bytes, bytearray, memoryview)

#: A time that a program gives: a number is of seconds.
Time: TypeAlias = "float | timedelta"


def number(value: object, ctype: Any, what: str) -> int:
    """`value` as the C integer type `ctype`, or an error if it is not one."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{what} is a whole number, not {type(value).__name__}")
    low, high = _RANGES[ctype]
    if not low <= value <= high:
        raise ValueError(f"{what} must be from {low} to {high}, not {value}")
    return int(value)


#: The longest time for C, in either unit.
_LONGEST = 2**62


def milliseconds(value: object, what: str) -> int:
    """A time of the program, a number of seconds or a `timedelta`, in
    milliseconds for C. One that is not zero is never zero there, and one longer
    than any, as an infinite one, is the longest."""
    if isinstance(value, timedelta):
        value = value.total_seconds()
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(
            f"{what} is a number of seconds, or a timedelta, not {type(value).__name__}"
        )
    if isinstance(value, float) and math.isnan(value):
        raise ValueError(f"{what} is not a number")
    given = round(max(-_LONGEST, min(value * 1000, _LONGEST)))
    return given or (value > 0) - (value < 0)


def whole_seconds(value: object, what: str) -> int:
    """A time of the program for C, which has it in seconds there: what is left of
    one is not counted."""
    if isinstance(value, timedelta):
        return value // timedelta(seconds=1)
    milliseconds(value, what)
    assert isinstance(value, (int, float))
    return math.floor(max(-_LONGEST, min(value, _LONGEST)))


def seconds(limit_ms: int) -> float:
    """A limit of C as a transport of the program is told it: -1 is none."""
    return -1 if limit_ms < 0 else limit_ms / 1000


def limit(value: object, what: str) -> int:
    """A time for C, where 0 is one not given: None here. A 0 here would fail
    at once."""
    if value is None:
        return 0
    given = milliseconds(value, what)
    if given == 0:
        raise ValueError(
            f"{what} cannot be 0: it would fail at once. None is the default, and a "
            "negative number is no limit"
        )
    return given


def kept(value: object, what: str) -> int:
    """How much of an unread answer C keeps: there 0 is not given, None here,
    and a negative number is nothing."""
    if value is None:
        return 0
    given = number(value, c_int64, what)
    if given < 0:
        raise ValueError(f"{what} cannot be negative: 0 keeps nothing")
    return given or -1


def limit_of_size(value: object, what: str) -> int:
    """How many bytes, 0 for what C chooses."""
    given = number(value, c_int64, what)
    if given < 0:
        raise ValueError(f"{what} cannot be negative")
    return given


def spoken(version: object, what: str) -> int:
    """A version of KMIP for C, where 0 is one not given: None here."""
    if version is None:
        return 0
    given = number(version, c_uint32, what)
    if given == 0:
        raise ValueError(f"{what} is a Version, or None to ask the server which")
    return given


def flag(value: object, what: str) -> bool:
    """`value` as a C `bool`: only `True` or `False`."""
    if not isinstance(value, bool):
        raise TypeError(f"{what} is True or False, not {type(value).__name__}")
    return value


class NotUnicode(UnicodeEncodeError):
    """Python's error of half a surrogate pair, without the value, which may be
    a password: it only names the field."""

    def __str__(self) -> str:
        return self.reason


def utf8(value: str, what: str) -> bytes:
    """`value` in UTF-8."""
    with contextlib.suppress(UnicodeEncodeError):
        return value.encode("utf-8")
    # Out of the `with`, so that Python's error is not kept as the context.
    raise NotUnicode("utf-8", "", 0, 0, f"{what} is not valid Unicode text")


def text(value: object, what: str) -> bytes:
    """`value` as a C string: UTF-8, without a zero byte."""
    if not isinstance(value, str):
        raise TypeError(f"{what} is a str, not {type(value).__name__}")
    encoded = utf8(value, what)
    if b"\0" in encoded:
        raise ValueError(f"{what} cannot hold a zero byte")
    return encoded


def buffer(value: object, what: str) -> tuple[Array[c_uint8], int]:
    """A C copy of bytes given as `bytes`, `bytearray` or `memoryview`, made
    without another copy in Python (which could not be erased), and their
    length. The array has at least one byte: empty is not absent."""
    if not isinstance(value, BYTES):
        raise TypeError(f"{what} is bytes, bytearray or memoryview, not {type(value).__name__}")
    view = memoryview(value)
    if view.format != "B" or view.ndim != 1:
        if not view.c_contiguous:
            raise ValueError(f"{what}: the memoryview is not contiguous")
        view = view.cast("B")
    length = view.nbytes
    if length == 0:
        return (c_uint8 * 1)(), 0
    return (c_uint8 * length).from_buffer_copy(view), length


def wipe(array: Array[Any]) -> None:
    """Overwrites a C array with zeros."""
    memset(addressof(array), 0, sizeof(array))


def set_field(c: Any, name: str, value: object, what: str) -> None:
    """Sets the field `name` of the C structure `c`, checked against its type."""
    ctype = dict(type(c)._fields_)[name]
    if ctype is c_bool:
        setattr(c, name, flag(value, what))
    elif ctype in _RANGES:
        setattr(c, name, number(value, ctype, what))
    else:
        setattr(c, name, value)
