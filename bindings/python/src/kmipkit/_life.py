"""How an object that holds a handle of the library lives and ends.

A `Life` counts the calls in progress on the handle, by thread, so that:

- closing waits until no call is in progress, and a call that starts after
  it raises `ClosedError`: the handle is never freed under a call;
- a call made again on a thread already inside one (from a callback the
  library is running for it: a trace, a transport, a handler) raises
  `RuntimeError`, and so does closing from there, which would free the
  handle the library is using;
- the handle is freed once, whoever closes it at the same time: every `close`
  returns when it is freed, but one from a function that freeing it calls (the
  `close` of a transport), which does nothing;
- the finalizer, which runs when the object is collected or when the
  interpreter exits, never waits long and never frees a handle in use (a
  daemon thread may still be in a call at exit): then the handle is left to
  the end of the process.

A `Life` refers to nothing of its object, so that the finalizer can hold it
without keeping the object alive.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from contextvars import Context
from ctypes import c_void_p
from typing import NoReturn, TypeVar

from .errors import ClosedError

_T = TypeVar("_T")

# How long a finalizer waits for the lock of a handle: it is only held for
# moments, but a finalizer must never block the exit.
_FINALIZER_WAIT = 1.0


class Uncopied:
    """An object that holds a handle: a copy would use it without what keeps it
    alive, nor the functions C calls for it."""

    def __reduce_ex__(self, protocol: object) -> NoReturn:
        raise TypeError(f"a {type(self).__name__} cannot be copied nor pickled")


@contextmanager
def received(free: Callable[[int], None]) -> Iterator[c_void_p]:
    """Where C puts a handle, freed if an exception comes before `taken` gives
    it an owner: one a signal raises (Ctrl+C) comes as soon as C returns."""
    out = c_void_p()
    try:
        yield out
    except BaseException:
        if out.value:
            free(out.value)
        raise


def taken(out: c_void_p) -> int:
    """The handle in `out`, for its owner."""
    handle, out.value = out.value, None
    assert handle is not None
    return handle


def closed_meanwhile(close: Callable[[], object]) -> None:
    """Runs `close`, which waits, on a thread of its own: not a daemon, so that
    the exit of the interpreter waits for it. In a context of its own: it is not in
    the exchange or the call that asks for it."""
    # At the exit no thread can be started: the finalizer frees it.
    with suppress(RuntimeError):
        threading.Thread(
            target=Context().run, args=(close,), name="kmipkit-close", daemon=False
        ).start()


class Life:
    """The handle of an object of the library and the calls in progress on it."""

    def __init__(
        self,
        handle: int,
        free: Callable[[int], None],
        what: str,
        *,
        one_at_a_time: bool = False,
    ) -> None:
        self.handle: int | None = handle
        self._free = free
        self._what = what
        self._one_at_a_time = one_at_a_time
        self._state = threading.Condition(threading.Lock())
        self._calls = 0
        self._held = 0
        self._threads: set[int] = set()
        self._closing = False
        # The thread that is freeing the handle.
        self._freer: int | None = None

    @property
    def closed(self) -> bool:
        return self.handle is None or self._closing

    @property
    def freed(self) -> bool:
        """Whether the library calls nothing for it any more."""
        return self.handle is None

    @property
    def here(self) -> bool:
        """Whether this thread is in a call on it, or is freeing it: in a
        function the library calls for it."""
        me = threading.get_ident()
        with self._state:
            return me in self._threads or me == self._freer

    @contextmanager
    def call(self) -> Iterator[int]:
        """The handle, for the duration of one call on it."""
        me = threading.get_ident()
        with self._state:
            if me in self._threads:
                raise RuntimeError(
                    f"the {self._what} is already in a call on this thread: a function "
                    "it calls (trace, request hook, transport, handler) cannot use it"
                )
            while self._one_at_a_time and self._calls and not self._closing:
                self._state.wait()
            if self._closing or self.handle is None:
                raise ClosedError(f"the {self._what} is closed")
            self._calls += 1
            self._threads.add(me)
            handle = self.handle
        try:
            yield handle
        finally:
            with self._state:
                self._calls -= 1
                self._threads.discard(me)
                self._state.notify_all()

    def also_inside(self, body: Callable[[int], object]) -> None:
        """Runs `body`, which must be quick and may be called during any call, with the
        handle; nothing if it is freed."""
        with self._state:
            if self.handle is not None and self._freer is None:
                body(self.handle)

    def while_open(self, body: Callable[[int], object]) -> None:
        """Runs `body`, which must be quick, with the handle while other
        calls use it; nothing if it is freed, or this thread is in one of
        those calls."""
        with self._state:
            if (
                self.handle is not None
                and self._freer is None
                and threading.get_ident() not in self._threads
            ):
                body(self.handle)

    def peek(self, body: Callable[[int], _T]) -> _T:
        """What `body`, which must be quick, gives of the handle while other
        calls use it, this thread's too."""
        with self._state:
            if self.handle is None or self._freer is not None:
                raise ClosedError(f"the {self._what} is closed")
            return body(self.handle)

    def count(self, body: Callable[[int], int]) -> int:
        """What `body`, which must be quick, counts of the handle while other
        calls use it, this thread's too; 0 once it is freed."""
        with self._state:
            if self.handle is None or self._freer is not None:
                return 0
            return body(self.handle)

    def end_inside(self, body: Callable[[int], object]) -> bool:
        """In a call on it, runs `body` with the handle, and nobody else uses it
        from now on: whoever made the call closes it after. False, and nothing
        done, on any other thread."""
        with self._state:
            if self.handle is None or threading.get_ident() not in self._threads:
                return False
            body(self.handle)
            self._closing = True
            self._state.notify_all()
            return True

    def hold(self) -> None:
        """Counts something that uses the handle beyond a call (a client lent
        by a pool): closing waits for `release`, the finalizer leaves it."""
        with self._state:
            self._held += 1

    def release(self) -> None:
        with self._state:
            self._held -= 1
            self._state.notify_all()

    def stop(self) -> None:
        """From now on, a call that starts raises `ValueError`; those in
        progress go on. Not from inside a call on it."""
        self._outside(threading.get_ident())
        with self._state:
            self._closing = True
            # A call that waits for its turn (`one_at_a_time`) wakes now
            # and raises, instead of when the call before it ends.
            self._state.notify_all()

    def stop_with(self, body: Callable[[int], object]) -> None:
        """`stop` from anywhere, and then `body` with the handle, if nobody has freed it."""
        with self._state:
            self._closing = True
            self._state.notify_all()
            if self.handle is None or self._freer is not None:
                return
            handle = self.handle
            self._calls += 1
        try:
            body(handle)
        finally:
            with self._state:
                self._calls -= 1
                self._state.notify_all()

    def close(self) -> bool:
        """Stops new calls, waits for those in progress (and what is held) and
        frees the handle; False if it was already, or this is a function that
        freeing it calls. Not from inside a call on it."""
        me = threading.get_ident()
        self._outside(me)
        with self._state:
            if self._freer == me:
                return False
            self._closing = True
            self._state.notify_all()
            # All in one wait: while it waits for a call, another thread may
            # begin to free it.
            while self._freer is not None or self._calls or self._held:
                self._state.wait()
            if self.handle is None:
                return False
            handle = self.handle
            self._freer = me
        try:
            self._free(handle)
        finally:
            with self._state:
                self.handle = None
                self._freer = None
                self._state.notify_all()
        return True

    def free(self, handle: int) -> None:
        """Frees the handle that `take` gave."""
        self._free(handle)

    def busy(self) -> bool:
        """Whether `close` would wait now."""
        with self._state:
            return bool(self._freer is not None or self._calls or self._held)

    def refuse_inside(self) -> None:
        """Raises in a function that a call on it calls."""
        self._outside(threading.get_ident())

    def _outside(self, me: int) -> None:
        with self._state:
            if me in self._threads:
                raise RuntimeError(
                    f"the {self._what} cannot be closed by a function it calls "
                    "(trace, request hook, transport, handler): close it after the call returns"
                )

    def finalize(self) -> None:
        """For `weakref.finalize`: frees the handle unless it is in use or the
        lock cannot be had soon (at the exit of the interpreter, a daemon
        thread may be in a call); then it is left to the end of the process."""
        handle = self.take()
        if handle is not None:
            self._free(handle)

    def take(self) -> int | None:
        """For a finalizer that frees the handle its own way: the handle, now
        the caller's to free, or None when `finalize` would leave it (in use,
        already freed, or the lock not had soon)."""
        if not self._state.acquire(timeout=_FINALIZER_WAIT):
            return None
        try:
            if self.handle is None or self._freer is not None or self._calls or self._held:
                return None
            handle, self.handle = self.handle, None
        finally:
            self._state.release()
        return handle
