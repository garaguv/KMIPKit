"""What holds something of the C library."""

from __future__ import annotations

import logging
import os
import threading
import weakref
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from ctypes import Array, addressof, c_uint8, c_void_p, memmove, memset, sizeof, string_at
from datetime import timedelta
from enum import IntEnum
from itertools import count
from typing import Any, NoReturn

from kmipkit import Id, Item
from kmipkit._values import utf8
from kmipkit.constants import IdKind

from ._ffi import Identifier, lib
from .errors import INVALID_ARGUMENT, AgilityError

#: Whether this thread is in a listener, of whatever guard or store: `depth`.
_in_any = threading.local()


class Listening:
    """The listener of a guard or a store. The library has only a number, which
    `tell` finds it by while this keeps it: a function of Python that it calls
    cannot be freed under it, and one that refers to its guard or store does not
    keep it for ever."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        # Whether this thread is in the listener.
        self._inside = threading.local()
        # The last is the one in use; before it, one the library may still have
        # because an exception came while it was replaced.
        self._kept: list[Called] = []

    def refuse_inside(self) -> None:
        if self.is_inside():
            raise AgilityError(
                INVALID_ARGUMENT,
                "kmipkit-agility: a listener cannot close what holds it",
            )

    def set(self, listener: Callable[[Any], object] | None, give: Callable[[int], None]) -> None:
        """Puts `listener` in place of the one there is: `give` gives its number
        to the library, and returns once the old one is called no more."""
        # The library refuses it too, but the lock may be of a thread that waits
        # there for this listener to end, or for one that waits for this thread's.
        if getattr(_in_any, "depth", 0):
            raise AgilityError(
                INVALID_ARGUMENT, "kmipkit-agility: a listener cannot change a listener"
            )
        with self._lock:
            given = Called(listener, self._inside)
            self._kept.append(given)
            give(given.number)
            del self._kept[:-1]

    def is_inside(self) -> bool:
        """Whether this thread is in the listener."""
        return bool(getattr(self._inside, "depth", 0))

    def forget(self) -> None:
        """The library calls it no more."""
        self._kept.clear()


class Called:
    """A function of the program that the library calls by its number, while
    something keeps this."""

    def __init__(self, call: Callable[..., object] | None, inside: threading.local) -> None:
        self.call = call
        self.inside = inside
        self.number = next(_numbers)
        _called[self.number] = self

    @contextmanager
    def running(self) -> Iterator[None]:
        """This thread is in it."""
        levels = (self.inside, _in_any)
        for level in levels:
            level.depth = getattr(level, "depth", 0) + 1
        try:
            yield
        finally:
            for level in levels:
                level.depth -= 1


_numbers = count(1)
_called: weakref.WeakValueDictionary[int, Called] = weakref.WeakValueDictionary()


def called(number: int | None) -> Called | None:
    """The function of `number`, if it is still there."""
    return _called.get(number or 0)


_log = logging.getLogger("kmipkit_agility")


def tell(number: int | None, read: Callable[[], object], failed: str) -> None:
    """Calls the listener of `number`, if it is still there, with what `read`
    gives; what it raises is logged as `failed`, and does not cross into the
    library."""
    listener = called(number)
    if listener is None or listener.call is None:
        return
    try:
        told = read()
        with listener.running():
            listener.call(told)
    except Exception as error:  # noqa: BLE001 - it is told in the logs
        _log.error(failed, exc_info=error)


class _Held:
    """A pointer of the library and the threads that use it. It refers to
    nothing of its object, so that the finalizer can hold it."""

    def __init__(self, pointer: int | None, free: str) -> None:
        self._pointer = pointer
        self._free = free
        # The thread of each call in progress: a listener uses its own guard.
        self._users: list[int] = []
        # The thread that is taking the pointer, or freeing it.
        self._taker: int | None = None
        # What `leave` left to the last of the calls.
        self._left: int | None = None
        self._changed = threading.Condition(threading.Lock())

    @contextmanager
    def use(self, what: str) -> Iterator[int]:
        me = threading.get_ident()
        with self._changed:
            if self._pointer is None or self._taker is not None:
                raise ValueError(f"the {what} is closed")
            pointer = self._pointer
            self._users.append(me)
        try:
            yield pointer
        finally:
            left = None
            with self._changed:
                self._users.remove(me)
                if not self._users:
                    left, self._left = self._left, None
                self._changed.notify_all()
            if left:
                getattr(lib(), self._free)(left)

    def leave(self) -> None:
        """Frees it without waiting for its calls, which may be waiting for this
        one: the last of them does it. A new one finds it closed."""
        with self._changed:
            # Another thread that is freeing it goes on.
            if self._taker is not None:
                return
            pointer, self._pointer = self._pointer, None
            if self._users:
                self._left, pointer = pointer or self._left, None
        if pointer:
            getattr(lib(), self._free)(pointer)

    @contextmanager
    def take(self, what: str) -> Iterator[int | None]:
        """The pointer, now the caller's, once no call uses it; None if it was
        taken. From here on, a call that starts finds it closed, and another
        `take` waits for what is done inside the `with`."""
        me = threading.get_ident()
        with self._changed:
            if me in self._users:
                raise AgilityError(
                    INVALID_ARGUMENT,
                    f"kmipkit-agility: the {what} is in use on this thread: "
                    "close it after the call returns",
                )
            while self._taker is not None:
                self._changed.wait()
            self._taker = me
        try:
            with self._changed:
                # Ctrl+C here: it is still open.
                while self._pointer is not None and self._users:
                    self._changed.wait()
                pointer, self._pointer = self._pointer, None
            yield pointer
        finally:
            with self._changed:
                self._taker = None
                self._changed.notify_all()

    def free(self, what: str) -> bool:
        """Frees it, once; False if this thread is doing it already."""
        if self._taker == threading.get_ident():
            return False
        with self.take(what) as pointer:
            if pointer:
                getattr(lib(), self._free)(pointer)
        return True

    def finalize(self) -> None:
        """Frees it, unless a thread is in a call, as a daemon one may be at
        the exit of the interpreter: then it is left to the end of the process."""
        if not self._users and self._taker is None:
            self.free("object")


class Owned:
    """An object of the library: freed by `close()`, by the end of a `with`,
    or once it is no longer reachable."""

    def __init__(self, handle: int | None, free: str) -> None:
        self._held = _Held(handle, free)
        self._finalizer = weakref.finalize(self, self._held.finalize)

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError(f"a {type(self).__name__} cannot be copied nor pickled")

    def _use(self) -> AbstractContextManager[int]:
        """The pointer, for the calls made inside the `with`: `close()` waits
        for its end. No function of the program but a listener is called in it:
        what it gives (a path) is converted before."""
        return self._held.use(type(self).__name__)

    def _give_away(self) -> int:
        """The pointer, which the caller now owns: closing this no longer frees it."""
        with self._held.take(type(self).__name__) as handle:
            if handle is None:
                raise ValueError(f"the {type(self).__name__} is closed")
            return handle

    def close(self) -> None:
        """Frees it, once the calls in progress on it end. Closing it again
        does nothing."""
        self._held.free(type(self).__name__)

    def __enter__(self) -> Any:
        return self

    def __exit__(self, *exception: object) -> None:
        self.close()


def expect(kind: type[Owned], value: object, what: str) -> None:
    """Refuses a `value` of another class: the library would read its pointer
    as that of a `kind`."""
    if not isinstance(value, kind):
        raise TypeError(f"{what} is a {kind.__name__}, not {type(value).__name__}")


def whole(value: object, what: str, bits: int = 32) -> int:
    """`value` as an unsigned number of C, which would cut a larger one."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{what} is a whole number, not {type(value).__name__}")
    if value < 0:
        raise ValueError(f"{what} is negative: {value}")
    if value >> bits:
        raise ValueError(f"{what} is too large: {value}")
    return int(value)


def ms(duration: timedelta | None, *, for_ever: bool = False) -> int:
    """Milliseconds for the library; None and zero are 0, its default. A
    negative duration is a `ValueError` or, if it says `for_ever`, -1."""
    if not duration:
        return 0
    if duration < timedelta(0):
        if for_ever:
            return -1
        raise ValueError(f"a duration is negative: {duration}")
    # In whole numbers: seconds as a float are one less now and then.
    return max(1, duration // timedelta(milliseconds=1))


def flag(value: object, what: str) -> bool:
    """`value`, which is True or False: any text would be true."""
    if not isinstance(value, bool):
        raise TypeError(f"{what} is True or False, not {type(value).__name__}")
    return value


def bare(identifier: str | Id | None) -> str | None:
    """The text of `identifier`, whichever its kind."""
    return identifier.text if isinstance(identifier, Id) else identifier


def named(identifier: str | Id | None, what: str) -> Identifier:
    """`identifier` for the library: a text, or a *Reference* of KMIP 3.0.
    Another form of `Id` is a `ValueError`."""
    if not isinstance(identifier, Id):
        return Identifier(c_text(identifier), IdKind.TEXT)
    if identifier.kind not in (IdKind.TEXT, IdKind.REFERENCE):
        raise ValueError(f"{what} is an identifier or a reference, not a {identifier.kind.name}")
    return Identifier(c_text(identifier.text), identifier.kind)


def read_item(address: int, length: int) -> Item:
    """The item encoded at `address`, whose copy is wiped: it may hold a key."""
    copy = bytearray((c_uint8 * length).from_address(address))
    try:
        return Item.decode(copy)
    finally:
        copy[:] = bytes(length)


def c_text(text: str | os.PathLike[str] | None, what: str = "a text") -> bytes | None:
    """`text` as a C string, or None. A zero byte, which C would cut the
    text short at, is a `ValueError`, and so is what is not Unicode."""
    if text is None:
        return None
    encoded = utf8(os.fspath(text), what)
    if b"\0" in encoded:
        raise ValueError("a text holds a zero byte, which C cannot carry")
    return encoded


def c_bytes(value: bytes | bytearray | memoryview) -> tuple[Array[c_uint8], int]:
    """A C copy of `value`, made without another copy in Python (which could
    not be wiped), for `wipe` once the call returns; and its length."""
    view = memoryview(value).cast("B")
    if not view.nbytes:
        return (c_uint8 * 1)(), 0
    return (c_uint8 * view.nbytes).from_buffer_copy(view), view.nbytes


def encoded(item: Item) -> Array[c_uint8]:
    """`item` in TTLV, for C, and for `wipe` once the call returns: it may hold a
    secret, and nobody can overwrite the `bytes` of `Item.encode`."""
    with item._encoded() as out:
        array: Array[c_uint8] = (c_uint8 * out.len)()
        memmove(array, out.data, out.len)
    return array


def wipe(array: Array[Any]) -> None:
    """Overwrites a C array with zeros."""
    memset(addressof(array), 0, sizeof(array))


def known(kind: type[IntEnum], number: int) -> Any:
    """`number` as one of `kind`, or the number itself: a newer library may
    say a value this package has no name for."""
    try:
        return kind(number)
    except ValueError:
        return int(number)


def owned_text(pointer: c_void_p) -> str:
    """The text the library gave at `pointer`, which is then freed."""
    try:
        return string_at(pointer.value).decode("utf-8") if pointer.value else ""
    finally:
        lib().kmip_agility_string_free(pointer)


def made(function: Callable[..., int], *arguments: Any) -> int:
    """Calls `function(*arguments, &out, &error)`: what it put in `out`."""
    from ctypes import byref

    from .errors import check

    out = c_void_p()
    check(lambda error: function(*arguments, byref(out), error))
    assert out.value is not None
    return out.value


def strings(pointer: c_void_p) -> list[str]:
    """The texts of a kmip_agility_strings, which is then freed."""
    try:
        count = lib().kmip_agility_strings_count(pointer)
        return [
            lib().kmip_agility_strings_at(pointer, index).decode("utf-8") for index in range(count)
        ]
    finally:
        lib().kmip_agility_strings_free(pointer)
