"""The asynchronous pool, for `asyncio`.

    async with await AsyncPool.connect(options, 4) as pool:
        responses = await asyncio.gather(
            *(pool.get(id) for id in ids)
        )

A request returns as soon as the library has read it; the answer arrives on
a thread of the pool, where every request in flight advances (a hundred
requests are one thread, not a hundred), and is handed to the event loop
that awaits it. Nothing of the event loop is blocked while requests are in
flight.

An awaited request that is cancelled is abandoned: one that waits for a
connection is not sent, and the connection of one already sent is closed; the
server may have done it.

`AsyncPool.acquire` takes one of its connections for several requests
(`AsyncClient`), and `AsyncPool.over` carries the messages through a transport of the program
(`AsyncTransport`), whose `exchange` is a coroutine.
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import functools
import itertools
import logging
import threading
import weakref
from collections.abc import Sequence
from ctypes import byref, c_size_t, c_uint32, c_void_p, sizeof, string_at
from typing import TYPE_CHECKING, Any, ClassVar, Protocol, TypeVar

from . import _convert, _ffi, _library, daily
from . import kem as _kem
from ._core import Bytes, Call, Id, Request, Response
from ._life import Life, closed_meanwhile, received, taken
from ._logs import in_a_line
from ._values import Time, buffer, milliseconds, number, seconds, spoken, wipe
from .client import (
    Refuse,
    TlsDetails,
    _agreed,
    _Changeable,
    _request_hook_function,
    _that_answers,
    _trace_function,
    fail_reply,
    options_to_c,
    pool_wait,
    say_carried,
    say_tls,
)
from .constants import Version
from .daily import EncryptedData, Found, PostQuantumReadiness, Protection
from .errors import ClosedError, KmipError, check, error_from
from .item import Item, _take_string
from .kem import SharedKey
from .operations import AsyncOperations, DestroyResponse
from .parts import AsyncInParts
from .purge import Purged, PurgePlan, _asked, _planned
from .rotate import RotatedKey

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from ._convert import Structure
    from .batch import AsyncBatch
    from .client import DetectedProfile, Event, Options, RequestHook, Trace, Verdict
    from .operations import PollResponse

_R = TypeVar("_R", bound=Response)

_log = logging.getLogger("kmipkit")


def _lib() -> Any:
    return _library.lib()


# What is waiting for an answer, by the number given to C as `user`: the
# loop and future to give it to, how to read it, the pool that sent it, the
# trace and the request hook the pool had then, and the context the request was
# made in (the current span), if the pool had a trace.
# A number, not a Python object, crosses into C, so that nothing is freed
# while C holds it; and the entry keeps the pool, so that a pool whose
# awaits were cancelled is not collected while its requests run in C; and it
# keeps the functions the request may call (`_Given`).
_pending: dict[
    int,
    tuple[
        asyncio.AbstractEventLoop,
        _Answer,
        Any,
        AsyncPool,
        _Given,
        _Given,
        contextvars.Context | None,
    ],
] = {}
_pending_lock = threading.Lock()
_numbers = itertools.count(1)


class AnswerKept(Exception):
    """The `__cause__` of the `CancelledError` of an `AsyncPool.wait_for` or an
    `AsyncPool.purge` or an `AsyncPool.rotate_key` whose answer had come: `answer` has
    it, since it cannot be asked for again. It is not an error, and is never raised by
    itself. From 2.0.0 on."""

    answer: PollResponse | Purged | RotatedKey

    def __init__(self, answer: PollResponse | Purged | RotatedKey) -> None:
        super().__init__("the answer had come when its task was cancelled: `answer` has it")
        self.answer = answer


class _Answer(asyncio.Future[Any]):
    """The answer of a request. `after` is what became of it if the program
    cancelled this one meanwhile."""

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        super().__init__(loop=loop)
        self.after: asyncio.Future[Any] = loop.create_future()


async def _waited(answer: _Answer, *, keeps: bool = False) -> Any:
    """The answer. The `CancelledError` of a task that is cancelled has the
    error of the library, which says whether the request had been sent, as its
    `__cause__`. With `keeps`, that of one whose good answer had come is an
    `AnswerKept` with it. Its own type is never another: `asyncio.timeout`
    knows it by that."""
    try:
        return await answer
    except asyncio.CancelledError as cancelled:
        came: asyncio.Future[Any] = answer
        if answer.cancelled():
            came = answer.after
            # At once, but for a request hook that is taking its time.
            with contextlib.suppress(asyncio.CancelledError):
                await asyncio.wait({came}, timeout=1)
        if came.done():
            outcome = came.exception() or came.result()
            if isinstance(outcome, KmipError):
                raise cancelled from outcome
            if keeps and not isinstance(outcome, BaseException):
                raise cancelled from AnswerKept(outcome)
        raise


def _settle(future: _Answer, outcome: Any) -> None:
    if future.cancelled():
        if isinstance(outcome, AsyncClient):
            outcome.close()  # Nobody waits for it: back to its pool.
        future.after.set_result(outcome)
        return
    if isinstance(outcome, BaseException):
        future.set_exception(outcome)
    else:
        future.set_result(outcome)


def _abandon(pool: int, user: int, future: _Answer) -> None:
    """Cancels in C the request whose future was cancelled."""
    if not future.cancelled():
        return
    with _pending_lock:
        # Until its completion is called C has the request, and so its pool.
        if user in _pending:
            _lib().kmip_async_pool_cancel(pool, user)


def _running_loop() -> asyncio.AbstractEventLoop | None:
    try:
        return asyncio.get_running_loop()
    except RuntimeError:
        return None


# Set on a thread of a pool while it runs Python: while it delivers an
# answer, and while it calls the trace or the request hook. A close there
# (from a callback) would wait for that same thread, so it raises instead.
_on_pool_thread = threading.local()


def _on_a_pool_thread() -> bool:
    return bool(getattr(_on_pool_thread, "active", False))


def _may_wait_for_itself() -> bool:
    """Whether freeing a pool here could wait for this very thread. A handler
    of the logs does not know whether its line is on a pool's thread."""
    return _on_a_pool_thread() or in_a_line()


def _deliver(user: int | None, read: Any) -> None:
    """On the thread of the pool: reads the answer for `user` while it lives,
    and hands it to the loop that waits for it. Nothing raises back into C."""
    previous = _on_a_pool_thread()
    _on_pool_thread.active = True
    try:
        with _pending_lock:
            entry = _pending.pop(user or 0, None)
        if entry is None:
            return
        loop, future, how = entry[:3]
        # The pool may go with its last reference here, on its own thread:
        # its finalizer frees it on another one (`_finalize`).
        del entry
        try:
            outcome = read(how)
        except BaseException as error:  # noqa: BLE001 - nothing may cross back into C
            outcome = error
        try:
            loop.call_soon_threadsafe(_settle, future, outcome)
        except RuntimeError:
            # A loop that was closed has nobody waiting any more.
            if isinstance(outcome, AsyncClient):
                outcome.close()
    except BaseException:  # noqa: BLE001
        return
    finally:
        _on_pool_thread.active = previous


# What a raw send waits for, in place of a response class: the payload.
_RAW = object()
# What an exchange waits for: the `kmip_bytes` lent to the completion.
_MESSAGE = object()
# What a part of data waits for: the bytes the server gave, lent to the completion.
_PIECE = object()
# What a detection waits for: the `kmip_detected` lent to the completion.
_DETECTED = object()
_READINESS = object()


def _on_completion(user: int | None, status: int, response: int | None, error: int | None) -> None:
    def read(response_class: Any) -> Any:
        if status != 0:
            return error_from(status, error)
        if response_class is _RAW:
            # The payload of kmip_async_send_raw or of kmip_async_send_operation,
            # lent for this call: copied.
            return Item._copy_of(response)
        if response_class is _MESSAGE:
            answer = _ffi.kmip_bytes.from_address(response or 0)
            return string_at(answer.data, answer.len)
        if response_class is _PIECE:
            piece = _ffi.kmip_bytes.from_address(response or 0)
            return string_at(piece.data, piece.len) if piece.len else b""
        if response_class is _DETECTED:
            # The detection of kmip_async_detect_profile, lent: copied.
            from .client import _read_detected

            return _read_detected(response or 0)
        if response_class is _READINESS:
            # Lent for this call too.
            return daily._read_readiness(response or 0)
        c_response = response_class._C.from_address(response)
        if response_class in (PurgePlan, Purged, RotatedKey, SharedKey):
            return response_class._read(c_response)
        # The structure lives only during this call: everything is copied.
        return _convert.payload_from_c(response_class, c_response)

    _deliver(user, read)


def _on_batch(user: int | None, status: int, results: int | None, error: int | None) -> None:
    from .batch import _results

    def read(receipts: Any) -> Any:
        if status != 0:
            return error_from(status, error)
        return _results(results or 0, receipts)

    _deliver(user, read)


def _on_client(user: int | None, status: int, client: int | None, error: int | None) -> None:
    def read(made: Any) -> Any:
        if status != 0:
            return error_from(status, error)
        return made(client)

    _deliver(user, read)


# The functions C calls, alive as long as the module.
_COMPLETION = _ffi.kmip_completion(_on_completion)
_BATCH_COMPLETION = _ffi.kmip_batch_completion(_on_batch)
_CLIENT_COMPLETION = _ffi.kmip_async_client_completion(_on_client)


def _free_pool(handle: int) -> None:
    """Frees a pool now, for `close`: it waits for every request in flight
    and for the pool's thread to end (`close` refuses to run on that
    thread)."""
    _lib().kmip_async_pool_free(handle)


def _free_holding(handle: int, held: list[Any]) -> None:
    """Frees a pool; `held`, the functions C calls for it (its trace, its
    request hook, its transport), are held until the library will call them
    no more: until the free returns."""
    _lib().kmip_async_pool_free(handle)
    del held


def _finalize(life: Life, held: list[Any]) -> None:
    """The finalizer of a pool nobody refers to any more.

    It runs wherever the last reference went or the collector ran: on the
    event loop's thread (where a free would block the loop until every
    request in flight is answered), under `_pending_lock` (which those
    answers need: a deadlock), or on the pool's own thread (whose end the
    free waits for). So it never frees where it runs: a thread of its own
    does, and holds the functions C calls until the free returns."""
    handle = life.take()
    if handle is None:
        return
    # At the exit of the interpreter (`weakref.finalize` runs then for the
    # pools still alive) no thread can be started, or one would not be
    # waited for: the pool is freed here, as before the exit, unless this is
    # its own thread; then it is left to the end of the process.
    #
    # The thread is not a daemon, so that the exit waits for the free: a
    # thread started from one Python did not start (the pool's own thread,
    # where the collector may run) would be a daemon by default, as that
    # thread is, and the exit would cut the free short.
    if threading.main_thread().is_alive():
        try:
            threading.Thread(
                target=_free_holding, args=(handle, held), name="kmipkit-free", daemon=False
            ).start()
        except RuntimeError:
            pass
        else:
            return
    if not _may_wait_for_itself():
        _free_holding(handle, held)


class _Function:
    """A trace or a request hook of the program (or None), and the function C
    calls for it on the pool's thread, which `caller` makes.

    That function refers to this only weakly. The finalizer of the pool holds
    it (C may call it until the free returns), and a trace or a
    hook that refers to its pool must not keep the pool for ever: once the
    pool is collected, what C still traces while it is freed is dropped, and
    what it still asks a hook is refused."""

    def __init__(self, given: Any, caller: Callable[[weakref.ref[_Function] | None], Any]) -> None:
        self.given = given
        self.function = caller(None if given is None else weakref.ref(self))


class _Given:
    """What a pool was given for its trace or its request hook.

    A request may call the one the pool had when it was sent, and those given
    since, until its completion is called. So each refers to the one that
    replaced it, and the entry of a request in `_pending` refers to the
    first: one that was replaced goes with the last request that could call
    it, and no list of them grows."""

    def __init__(self, *kept: _Function) -> None:
        # The last is the one in use; before it, in a client taken from a pool,
        # the others that its connection may have.
        self.kept = kept
        self.next: _Given | None = None

    @property
    def function(self) -> Any:
        return self.kept[-1].function

    def lent(self) -> _Given:
        """What a client has that was asked for when the pool had this: this
        and those that replaced it until now, and not what holds those given
        later."""
        kept = list(self.kept)
        last = self
        while last.next is not None:
            last = last.next
            kept.extend(last.kept)
        return _Given(*kept)


@contextlib.contextmanager
def _as_the_pool() -> Iterator[None]:
    """Marks the thread as the pool's, so that a close from a function of the
    program raises instead of waiting for its own thread."""
    previous = _on_a_pool_thread()
    _on_pool_thread.active = True
    try:
        yield
    finally:
        _on_pool_thread.active = previous


def _given(reference: weakref.ref[_Function]) -> Any:
    # Not the `_Function`: the function may drop the last reference to its pool.
    alive = reference()
    return None if alive is None else alive.given


def _as_the_pools(function: Any) -> Any:
    """`function`, for C to call on the pool's thread: what `ctypes` does when
    it raises (`sys.unraisablehook`) is done as the pool too."""

    def called(*arguments: Any) -> None:
        with _as_the_pool():
            function(*arguments)

    return type(function)(called)


def _made_in(user: int) -> contextvars.Context | None:
    """The context the request `user` was made in: its trace runs in it."""
    with _pending_lock:
        entry = _pending.get(user)
        return None if entry is None else entry[6]


def _trace_caller(reference: weakref.ref[_Function] | None) -> Any:
    if reference is None:
        return _trace_function(None)

    def forward(event: Event) -> None:
        trace = _given(reference)
        if trace is not None:
            trace(event)

    return _as_the_pools(_trace_function(forward, _made_in))


def _hook_caller(reference: weakref.ref[_Function] | None) -> Any:
    if reference is None:
        return _request_hook_function(None)

    def forward(message: Item) -> Verdict:
        hook = _given(reference)
        if hook is None:
            # Never sent unjudged.
            return Refuse("the pool is closed")
        verdict: Verdict = hook(message)
        return verdict

    return _as_the_pools(_request_hook_function(forward))


# ---------------------------------------------------------------------------
# A transport of the caller's own
# ---------------------------------------------------------------------------


class AsyncTransport(Protocol):
    """A way of carrying messages of the caller's own (a tunnel, a test
    double), for `AsyncPool.over`: what `Transport` is for a client.

    It may also have a `close()` method (not a coroutine), called once: when
    the pool is closed, or as soon as an exchange fails (`exchange` raised,
    ran out of time, or what it returned is not bytes), since a late answer
    must not be read as the answer to the next request. Bytes that come back
    keep the transport, even bytes that cannot be read as a response. So does
    a `ConfigurationError` that `exchange` raises, which says that nothing was
    sent, as for `Transport`. The other errors of this library that it raises
    are as for `Transport` too.

    It may also have these, from 1.4.0 on:

    - `encoding`, an `Encoding`: what the messages are written in, TTLV
      without it. With JSON or XML, `exchange` is given that text, and what
      it returns is read as it: the library translates. - `tls_details`, a
      `TlsDetails`: what TLS agreed on for the connection the messages travel
      on, for `AsyncPool.tls_details`: read each time that is, on its thread.
      None: not TLS, or not said. - `limit_exchange(seconds: float)`, not a
      coroutine, from 1.5.0 on: called before `exchange` for a call with an
      `exchange_timeout` of its own, with what that exchange may take
      (negative: no limit). For a transport that passes it on: the pool ends the
      exchange by itself. It runs on a thread of the pool and must not block. -
      `exchange_timeout`, from 1.6.0 on: how long an exchange may take if its
      call does not say, in seconds or a `timedelta`; 0, or without it, 120 seconds; negative,
      no limit. Read once, by `AsyncPool.over`. - `pool_wait`, from 2.0.0 on: how
      long a request waits for the transport while another has it, as
      `Options.pool_wait`. Read once too.

    `exchange` and `close` run on the event loop `AsyncPool.over` was awaited on. If that loop
    is closed, every exchange fails, and `close` runs on the thread that
    finds it closed."""

    async def exchange(self, request: bytes) -> bytes:
        """Sends one request message (TTLV, or `encoding`) and returns the
        response message, in the same. An exception says there is none; its
        text is the reason. One runs at a time. One that runs out of time (120
        seconds, or the `exchange_timeout` of the transport or of its `Call`)
        is cancelled.

        The library sees the size of the response when it is whole. A transport
        that reads it from a stream takes how much to read from
        `kmipkit.message_length`, which refuses one that is too large.

        `request` is an immutable `bytes` with the whole message, key
        material included: neither the package nor the transport can erase
        it, and it stays in memory until it is collected. So does what this
        returns; the package erases only its own copy of it."""
        ...


class _Reply:
    """Where the answer to one exchange is given to C, exactly once. One that
    is lost is given as failed when it is collected: the loop was closed
    before it ran the exchange, or the task was destroyed or cancelled."""

    def __init__(self, handle: int) -> None:
        self._handle: int | None = handle

    def give(self, response: bytes) -> None:
        array, size = buffer(response, "what AsyncTransport.exchange returns")
        try:
            handle, self._handle = self._handle, None
            _lib().kmip_async_reply_set(handle, array, size)
        finally:
            wipe(array)

    def fail(self, error: BaseException) -> None:
        handle, self._handle = self._handle, None
        # Null, if it was given already, does nothing.
        fail_reply(handle, error, "kmip_async_reply_fail")

    @property
    def given(self) -> bool:
        return self._handle is None

    def __del__(self) -> None:
        if self._handle is not None:
            self.fail(RuntimeError("the exchange ended without an answer"))


# In what an exchange runs, the tasks and threads it starts too: its transport,
# and the reply the pool waits for.
_exchanging: contextvars.ContextVar[tuple[_Carrier, _Reply] | None] = contextvars.ContextVar(
    "kmipkit_exchanging", default=None
)


class _Carrier:
    """A transport, the loop it runs on, and the exchange it is in."""

    def __init__(self, transport: AsyncTransport, loop: asyncio.AbstractEventLoop) -> None:
        self.transport = transport
        self.loop = loop
        self._exchange: asyncio.Task[None] | None = None
        self._ended = False

    def start(self, request: bytes, reply: _Reply) -> None:
        self._exchange = self.loop.create_task(self._carry(request, reply))

    @property
    def exchanging_here(self) -> bool:
        """Whether this is done by an exchange of it, not answered yet."""
        exchange = _exchanging.get()
        return exchange is not None and exchange[0] is self and not exchange[1].given

    async def _carry(self, request: bytes, reply: _Reply) -> None:
        _exchanging.set((self, reply))
        try:
            reply.give(await self.transport.exchange(request))
        except Exception as error:  # noqa: BLE001
            reply.fail(error)
        except BaseException as error:
            reply.fail(error)
            raise

    def close(self) -> None:
        """Closes the transport, on its loop if it runs: one that is stopped
        may be closed without running anything more."""
        try:
            if self.loop.is_running():
                self.loop.call_soon_threadsafe(self._end)
                return
        except RuntimeError:
            pass
        self._end()

    def _end(self) -> None:
        if self._ended:
            return
        self._ended = True
        previous = _on_a_pool_thread()
        _on_pool_thread.active = True
        try:
            # Nobody waits any more for one that is still running: it ran out
            # of time. On a closed loop it is only let go.
            exchange, self._exchange = self._exchange, None
            if exchange is not None and not self.loop.is_closed():
                exchange.cancel()
            closer = getattr(self.transport, "close", None)
            if callable(closer):
                closer()
        finally:
            _on_pool_thread.active = previous

    def __del__(self) -> None:
        # The pool was collected before C closed the transport, or the loop
        # was closed before it ran `_end`.
        if not self._ended:
            self.close()


def _carrier_functions(carrier: _Carrier) -> Any:
    """The `kmip_async_transport` of a carrier, which its functions refer to
    only weakly: the finalizer of the pool holds them, and a transport that
    refers to its pool must not keep the pool for ever. The pool, and so each
    of its requests, holds the carrier."""
    reference = weakref.ref(carrier)
    say_carried(c := _ffi.kmip_async_transport(), carrier.transport)
    if hasattr(carrier.transport, "exchange_timeout_ms"):
        # Nothing would read it, and the exchanges would have another limit.
        raise TypeError("the exchange_timeout of a transport is in seconds, without _ms")
    limited = callable(getattr(carrier.transport, "limit_exchange", None))
    timeout_ms = milliseconds(
        getattr(carrier.transport, "exchange_timeout", 0), "AsyncTransport.exchange_timeout"
    )
    wait_ms = pool_wait(getattr(carrier.transport, "pool_wait", None), "AsyncTransport.pool_wait")
    del carrier
    fields: dict[str, Any] = {name: kind for name, kind, *_ in _ffi.kmip_async_transport._fields_}

    def exchange(user: int | None, data: Any, length: int, handle: int) -> None:
        del user
        # Nothing may cross back into C, and the reply is given even if this
        # fails: it goes to the loop, or is collected.
        reply = _Reply(handle)
        try:
            carrier = reference()
            if carrier is not None:
                request = string_at(data, length)
                carrier.loop.call_soon_threadsafe(carrier.start, request, reply)
        except BaseException as error:  # noqa: BLE001
            reply.fail(error)

    def close(user: int | None) -> None:
        del user
        carrier = reference()
        if carrier is not None:
            carrier.close()

    def tls_details(user: int | None, out: int) -> None:
        del user
        carrier = reference()
        if carrier is not None:
            # On the thread of who asks, for whom the closing of the pool waits.
            with _as_the_pool():
                say_tls(carrier.transport, out)

    def limit(user: int | None, timeout_ms: int) -> None:
        del user
        carrier = reference()
        if carrier is None:
            return
        previous = _on_a_pool_thread()
        _on_pool_thread.active = True
        try:
            transport: Any = carrier.transport
            transport.limit_exchange(seconds(timeout_ms))
        except BaseException as error:  # noqa: BLE001 - it is only told
            _log.error("limit_exchange of a transport failed", exc_info=error)
        finally:
            _on_pool_thread.active = previous

    c.size = sizeof(_ffi.kmip_async_transport)
    c.exchange = fields["exchange"](exchange)
    c.close = fields["close"](close)
    c.tls_details = fields["tls_details"](tls_details)
    c.exchange_timeout_ms = timeout_ms
    c.pool_wait_ms = wait_ms
    if limited:
        c.limit_next_exchange = fields["limit_next_exchange"](limit)
    return c


class _Opening:
    """What ends the opening of a pool from another thread."""

    def __init__(self) -> None:
        self.handle: int | None = _lib().kmip_async_opening_new()

    def cancel(self) -> None:
        _lib().kmip_async_opening_cancel(self.handle)

    def __del__(self) -> None:
        _lib().kmip_async_opening_free(self.handle)


# That of the pool being made here, beside the arguments of the class, which one
# that inherits from it may have changed.
_opening: contextvars.ContextVar[_Opening | None] = contextvars.ContextVar(
    "kmipkit_opening", default=None
)


def _not_wanted(making: asyncio.Future[AsyncPool]) -> None:
    """Closes a pool that was made all the same once nobody waited for it."""
    if not making.cancelled() and making.exception() is None:
        making.result().close_now()


class AsyncPool(_Changeable, AsyncOperations):
    """Connections to one server for requests that do not block, as
    coroutines: `await pool.create(...)`, `await pool.send(request)`.

    Made with `await AsyncPool.connect(options, size)`, which opens the first
    connection on a thread of its own (`AsyncPool(options, size)` does the
    same, blocking), or over a transport of the caller's
    (`await AsyncPool.over(transport)`). Closed with `await pool.aclose()` or at the end of an
    `async with` block, which wait for every request in flight; `close()`
    is the same for code that is not a coroutine. A pool can be used from
    several threads and event loops at once.

    What the options said can be changed while it is used
    (`add_credential`, `set_settings`, `set_trace`, `set_request_hook`...):
    these are not coroutines, as they neither send anything nor wait.

    `await pool.acquire()` takes one of its connections, for several requests
    that go over the same one (`AsyncClient`).
    """

    _CHANGES: ClassVar[dict[str, str]] = {
        "add_credential": "kmip_async_pool_add_credential",
        "remove_credential": "kmip_async_pool_remove_credential",
        "add_vendor": "kmip_async_pool_add_vendor",
        "set_settings": "kmip_async_pool_set_settings",
        "settings": "kmip_async_pool_settings",
    }

    _carrier: _Carrier | None = None

    def __init__(self, options: Options, size: int) -> None:
        if not _library.has_async():
            raise RuntimeError("the KMIPKit library was built without its asynchronous pool")
        keep = _convert.Keep()
        error = c_void_p()
        with received(_free_pool) as handle:
            try:
                c, _ = options_to_c(options, keep)
                traced = _Given(_Function(options.trace, _trace_caller))
                hooked = _Given(_Function(options.request_hook, _hook_caller))
                c.trace = traced.function
                c.request_hook, c.request_hook_user = _that_answers(hooked.function)
                count = number(size, c_size_t, "size")
                opening = _opening.get()
                status = _lib().kmip_async_pool_new(
                    byref(c), count, opening and opening.handle, byref(handle), byref(error)
                )
            finally:
                keep.wipe()
            check(status, error)
            self._setup(taken(handle), traced, hooked, None, None)

    def _setup(
        self,
        handle: int,
        traced: _Given,
        hooked: _Given,
        carrier: _Carrier | None,
        functions: Any,
    ) -> None:
        life = Life(handle, _free_pool, "pool")
        self._keep(life, _finalize, handle, traced, hooked)
        self._carrier = carrier
        self._held.append(functions)

    def _keep(
        self,
        life: Life,
        finalizer: Callable[[Life, list[Any]], None],
        requests: int,
        traced: _Given,
        hooked: _Given,
    ) -> None:
        self._traced = traced
        self._hooked = hooked
        self._given_lock = threading.Lock()
        # The pool C cancels the requests of this one in: itself, or the one
        # a client was taken from.
        self._requests = requests
        self._lent: weakref.WeakSet[AsyncClient] = weakref.WeakSet()
        self._lent_lock = threading.Lock()
        # What C calls lives as long as the object and, after it, until the
        # finalizer's free returns: it refers to what the program gave
        # only weakly, so the finalizer can hold it.
        self._held: list[Any] = [traced.function, hooked.function]
        self._life = life
        with life.call() as handle:
            self._version = Version(_lib().kmip_async_pool_version(handle))
            self._size: int = _lib().kmip_async_pool_size(handle)
        self._finalizer = weakref.finalize(self, finalizer, life, self._held)

    @classmethod
    async def connect(cls, options: Options, size: int) -> AsyncPool:
        """A pool of at most `size` connections, the first of which is opened
        now, to agree with the server on the KMIP version. If the task that
        awaits it is cancelled, the opening ends, from 1.6.0 on."""
        if not _library.has_async():
            raise RuntimeError("the KMIPKit library was built without its asynchronous pool")
        opening = _Opening()

        def made() -> AsyncPool:
            _opening.set(opening)
            return cls(options, size)

        making = asyncio.ensure_future(asyncio.to_thread(made))
        try:
            return await asyncio.shield(making)
        except asyncio.CancelledError:
            opening.cancel()
            making.add_done_callback(_not_wanted)
            raise

    @classmethod
    async def over(cls, transport: AsyncTransport, version: int | None = None) -> AsyncPool:
        """A pool that carries its messages through `transport` instead of
        TLS. `version` is the KMIP version to speak (`Version`), or None to
        ask the server which. `transport` runs on the event loop that awaits
        this; the pool is used from any.

        It has one connection: its requests go one after the other. The pool
        cannot open the transport again and sends nothing twice: once an
        exchange has failed, the transport is closed (its `close`, if it has
        one) and every later request raises `ConnectionFailure` without
        sending anything. Make a new pool over a new transport then."""
        if not _library.has_async():
            raise RuntimeError("the KMIPKit library was built without its asynchronous pool")
        spoken_version = spoken(version, "version")
        carrier = _Carrier(transport, asyncio.get_running_loop())
        # On another thread: the answer about the version needs this one.
        return await asyncio.to_thread(cls._over, carrier, spoken_version)

    @classmethod
    def _over(cls, carrier: _Carrier, version: int) -> AsyncPool:
        c = _carrier_functions(carrier)
        error = c_void_p()
        with received(_free_pool) as handle:
            status = _lib().kmip_async_pool_over(byref(c), version, byref(handle), byref(error))
            check(status, error)
            pool = cls.__new__(cls)
            pool._setup(
                taken(handle),
                _Given(_Function(None, _trace_caller)),
                _Given(_Function(None, _hook_caller)),
                carrier,
                c,
            )
        return pool

    # ---- Life ------------------------------------------------------------

    @property
    def closed(self) -> bool:
        """Whether `close` was called (or `aclose`, or `close_now`). From
        1.3.0 on."""
        return self._life.closed

    def close_now(self) -> None:
        """`close` without waiting, so that it is the same in a coroutine. The
        requests under way end as they would, and what the pool has is freed
        then, on another thread; those that wait for a connection raise
        `ConfigurationError`, and are not sent; those made from now on raise
        `ClosedError`. `close` or `aclose` after it wait. From anywhere, a function
        the pool calls too. From 1.6.0 on."""
        self._life.stop_with(_lib().kmip_async_pool_close_now)
        for client in self._taken_from_it():
            client._life.stop_with(lambda _: None)
        closed_meanwhile(self.close)

    def _taken_from_it(self) -> list[AsyncClient]:
        with self._lent_lock:
            return list(self._lent)

    def close(self) -> None:
        """Closes the clients taken from it (`acquire`), waits until every
        request has been answered, closes the connections and stops the
        thread. It blocks while it waits: in a
        coroutine, `aclose` waits on another thread instead. Calls that start
        meanwhile raise `ValueError`. Not on the pool's own thread (in a
        function that runs while an answer is delivered), nor in a handler of
        the logs, which may be on it, nor on the event loop that runs its
        transport (`over`), nor in an exchange of it: `RuntimeError`.
        `close_now` does not wait."""
        self._refuse_here()
        if self._carrier is not None and _running_loop() is self._carrier.loop:
            raise RuntimeError(
                "the pool cannot be closed on the event loop that runs its transport, "
                "which its requests wait for: use `await pool.aclose()`"
            )
        # First: a client on its way finds the pool closing, and goes back.
        self._life.stop()
        for client in self._taken_from_it():
            client.close()
        self._life.close()
        self._finalizer.detach()
        self._let_go()

    def _let_go(self) -> None:
        """C calls them no more, but for a request in flight, which keeps its
        own (`_pending`), and what is closed keeps nothing. After a
        `set_trace` that found it closing has taken its own away."""
        with self._given_lock:
            self._held.clear()
            self._traced = _Given(_Function(None, _trace_caller))
            self._hooked = _Given(_Function(None, _hook_caller))

    async def aclose(self) -> None:
        """`close`, on another thread: the event loop goes on meanwhile."""
        # Here too: the other thread does not know what this one is in.
        self._refuse_here()
        await asyncio.to_thread(self.close)

    def _refuse_here(self) -> None:
        if _may_wait_for_itself():
            raise RuntimeError(
                "the pool cannot be closed on its own thread: it would wait for itself"
            )
        if self._carrier is not None and self._carrier.exchanging_here:
            raise RuntimeError(
                "the pool cannot be closed by an exchange of its transport: it would wait for it"
            )

    async def __aenter__(self) -> AsyncPool:
        return self

    async def __aexit__(self, *exception: object) -> None:
        await self.aclose()

    @property
    def version(self) -> Version:
        """The KMIP version the pool speaks: `str()` writes it as people do
        (`"2.1"`), and it is the number `Version.V2_1` too. Also after the
        pool is closed."""
        return self._version

    @property
    def tls_details(self) -> TlsDetails | None:
        """What TLS agreed on for the pool's connections: that of the one
        used last, known from the moment the pool is made. None when the
        transport is not TLS. From 1.4.0 on."""
        with self._life.call() as handle:
            return _agreed(_lib().kmip_async_pool_copy_tls_details, handle)

    @property
    def in_flight(self) -> int:
        """How many requests the pool has taken and not yet finished with: a
        request counts from the moment it is sent until its answer has been
        handed over (the coroutine that awaits it is resumed during that
        hand-over), so it may still count for a moment after the `await`
        returned. For a gauge of the load, not for synchronising: `aclose`
        is what waits for every request. 0 once the pool is closed."""
        return self._life.count(_lib().kmip_async_pool_in_flight)

    @property
    def size(self) -> int:
        """How many connections the pool may have open at once, also once it is
        closed."""
        return self._size

    @property
    def idle(self) -> int:
        """How many connections nobody is using.

        One that was closed, after a failure, a cancelled request or each
        request, counts too: its next request opens it again. 0 once it is closed.
        """
        return self._life.count(_lib().kmip_async_pool_idle)

    @property
    def in_use(self) -> int:
        """How many connections are lent to requests running now: 0 once the
        pool is closed. From 1.2.0 on."""
        return self._life.count(_lib().kmip_async_pool_in_use)

    # ---- Changing it -----------------------------------------------------

    def set_trace(self, trace: Trace | None) -> None:
        """Sets the function told what the requests that take a connection
        from now on do (None: none). It runs on the pool's thread, from 1.4.0
        on in the context (`contextvars`) the request was made in. Requests sent
        before may still call the old one until they are answered; then it is let go."""
        traced = _Given(_Function(trace, _trace_caller))
        with self._given_lock:
            error = c_void_p()
            # Before C has it: an exception on the way back loses neither. And
            # a request sent meanwhile has the old one, which keeps the new.
            self._held.append(traced.function)
            self._traced.next = traced
            try:
                with self._life.call() as handle:
                    status = _lib().kmip_async_pool_set_trace(
                        handle, traced.function, None, byref(error)
                    )
                check(status, error)
            except (KmipError, ValueError, RuntimeError):
                # A closed pool, a call from one of its functions, or C refused: C has not
                # the new one, and nothing keeps it.
                self._held.pop()
                self._traced.next = None
                raise
            self._traced = traced
            self._held[0] = self._held.pop()

    def set_request_hook(self, hook: RequestHook | None) -> None:
        """Sets the function asked about the request messages that take a
        connection from now on (`Options.request_hook`), by
        `validate_request` and `preview_request` too; None stops asking, and
        every request is sent as the program wrote it. It runs on the pool's
        thread. No request is sent unjudged because of the change: one
        already on a connection is judged by the old one, which is let go
        once the requests sent before are answered."""
        hooked = _Given(_Function(hook, _hook_caller))
        with self._given_lock:
            error = c_void_p()
            # As in `set_trace`.
            self._held.append(hooked.function)
            self._hooked.next = hooked
            try:
                with self._life.call() as handle:
                    status = _lib().kmip_async_pool_set_request_hook(
                        handle, *_that_answers(hooked.function), byref(error)
                    )
                check(status, error)
            except (KmipError, ValueError, RuntimeError):
                self._held.pop()
                self._hooked.next = None
                raise
            self._hooked = hooked
            self._held[1] = self._held.pop()

    # ---- Sending ---------------------------------------------------------

    def _register(self, how: Any) -> tuple[int, _Answer]:
        loop = asyncio.get_running_loop()
        future = _Answer(loop)
        number = next(_numbers)
        traced = self._traced
        made_in = None if traced.kept[-1].given is None else contextvars.copy_context()
        with _pending_lock:
            _pending[number] = (loop, future, how, self, traced, self._hooked, made_in)
        return number, future

    def _forget(self, number: int) -> None:
        with _pending_lock:
            _pending.pop(number, None)

    def _submit(self, how: Any, give: Callable[[int, int, Any], int]) -> _Answer:
        """What is to be awaited for the answer, read as `how` says, of the
        request `give(pool, ticket, error)` gives to C."""
        error = c_void_p()
        ticket, future = self._register(how)
        given = False
        try:
            with self._life.call() as handle:
                given = True
                status = give(handle, ticket, byref(error))
                future.add_done_callback(functools.partial(_abandon, self._requests, ticket))
        except BaseException:
            # Ctrl+C comes as C returns: the request may be in flight, and then
            # its entry keeps the functions it may call until it is answered.
            if not given:
                self._forget(ticket)
            future.cancel()
            raise
        if status != 0:
            # The completion function is never called for a request that was
            # not taken.
            self._forget(ticket)
            check(status, error)
        return future

    async def send(self, request: Request[_R], call: Call | None = None) -> _R:
        """Sends a request without blocking and waits for its answer: the
        response, or a `KmipError`."""
        response: _R = await _waited(self._answer(request, call))
        return response

    def _answer(self, request: Request[Any], call: Call | None = None) -> _Answer:
        """The future `send` awaits; `_answer_raw` and `_answer_batch` are those of
        the others. No task has it: who must have an answer although its task
        is cancelled (kmipkit_agility, of a request that makes a key) waits
        for the future, which the end of the event loop does not cancel as it
        does every task."""
        return self._give_request(
            request, call, request._RESPONSE, lambda *given: _lib().kmip_async_send_with(*given)
        )

    def _give_request(
        self, request: Request[Any], call: Call | None, how: Any, give: Callable[..., int]
    ) -> _Answer:
        _convert.check_request(request)
        keep = _convert.Keep()
        try:
            c_request = _convert.request_to_c(request, keep)
            c_call = _convert.call_to_c(call, keep)
            return self._submit(
                how,
                lambda pool, ticket, error: give(
                    pool, request.OPERATION, byref(c_request), c_call, _COMPLETION, ticket, error
                ),
            )
        finally:
            # The library copied what it needs: nothing given is kept.
            keep.wipe()

    async def send_raw(self, request: Request[Any], call: Call | None = None) -> Item:
        """`Client.send_raw` without blocking: sends a request and gives the
        payload of the response as the server wrote it, as an item, without
        reading it: to see what a server that does not follow KMIP answered.
        A refusal of the server is a `KmipError` as always.

        Nothing is taken out of the payload or rewritten:
        `UnreadableAttributes.KEEP` does not set attributes apart here,
        whether the call, the pool or its profile says it; the settings of
        JSON and XML still say how the message is written and read."""
        payload: Item = await _waited(self._answer_raw(request, call))
        return payload

    def _answer_raw(self, request: Request[Any], call: Call | None = None) -> _Answer:
        return self._give_request(
            request, call, _RAW, lambda *given: _lib().kmip_async_send_raw(*given)
        )

    async def send_operation(
        self, operation: int, payload: Sequence[Item] = (), call: Call | None = None
    ) -> Item:
        """`Client.send_operation` without blocking: asks for an operation by
        its number, with the fields of a payload the program writes, and gives
        the payload of the response as the server wrote it. From 1.4.0 on, and
        the number of an operation of KMIP from 1.5.0 on."""
        given = _convert.vendor_payload(payload)
        library = _lib()
        code = number(operation, c_uint32, "operation")
        keep = _convert.Keep()
        try:
            c_payload = _convert.vendor_payload_to_c(given, keep)
            c_call = _convert.call_to_c(call, keep)
            future = self._submit(
                _RAW,
                lambda pool, ticket, error: library.kmip_async_send_operation(
                    pool, code, c_payload, c_call, _COMPLETION, ticket, error
                ),
            )
        finally:
            # The library copied what it needs: nothing given is kept.
            keep.wipe()
        answer: Item = await _waited(future)
        return answer

    async def exchange(
        self, message: bytes | bytearray | memoryview, call: Call | None = None
    ) -> bytes:
        """`Client.exchange` without blocking: sends a message the program
        encoded itself, in TTLV, as it is, and gives the answer as it is.
        **The credentials of the pool are not added.** From 1.5.0 on."""
        library = _lib()
        data, length = buffer(message, "message")
        keep = _convert.Keep()
        try:
            c_call = _convert.call_to_c(call, keep)
            future = self._submit(
                _MESSAGE,
                lambda pool, ticket, error: library.kmip_async_exchange(
                    pool, data, length, c_call, _COMPLETION, ticket, error
                ),
            )
        finally:
            # The library copied what it needs: nothing given is kept.
            wipe(data)
            keep.wipe()
        answer: bytes = await _waited(future)
        return answer

    async def acquire(self) -> AsyncClient:
        """Takes a connection of the pool, for several requests that go over
        the same one, such as those of a session the server ties to its
        connection:

            async with await pool.acquire() as client:
                await client.query(...)

        If all are in use it waits for one, as long as `Options.pool_wait`
        says. A wait that is cancelled loses no connection: a client that was
        on its way goes back. `get` is the operation *Get* of KMIP. From an
        `AsyncClient` itself it is an `InvalidArgument`. From 1.5.0 on."""
        library = _lib()
        # Those its connection may have, or those that replace them.
        traced, hooked = self._traced, self._hooked
        future = self._submit(
            lambda client: AsyncClient._taken(self, client, traced, hooked),
            lambda pool, ticket, error: library.kmip_async_pool_acquire(
                pool, _CLIENT_COMPLETION, ticket, error
            ),
        )
        try:
            client: AsyncClient = await _waited(future)
        except BaseException:
            if future.done() and not future.cancelled() and future.exception() is None:
                future.result().close()  # The task was cancelled as it came.
            raise
        return client

    # ---- What programs use most -------------------------------------------

    async def encrypt_aes_gcm(
        self,
        key: str | Id,
        data: Bytes,
        *,
        additional_data: Bytes | None = None,
        call: Call | None = None,
    ) -> EncryptedData:
        """`Client.encrypt_aes_gcm` without blocking."""
        request = daily._encrypt(daily._AES_GCM, key, data, additional_data)
        return daily._encrypted(key, data, await self.send(request, call))

    async def decrypt_aes_gcm(
        self,
        encrypted: EncryptedData,
        *,
        additional_data: Bytes | None = None,
        call: Call | None = None,
    ) -> bytes:
        """`Client.decrypt_aes_gcm` without blocking."""
        request = daily._decrypt(daily._AES_GCM, encrypted, additional_data)
        return daily._decrypted(encrypted, await self.send(request, call))

    async def encrypt_chacha20_poly1305(
        self,
        key: str | Id,
        data: Bytes,
        *,
        additional_data: Bytes | None = None,
        call: Call | None = None,
    ) -> EncryptedData:
        """`Client.encrypt_chacha20_poly1305` without blocking."""
        request = daily._encrypt(daily._CHACHA20_POLY1305, key, data, additional_data)
        return daily._encrypted(key, data, await self.send(request, call))

    async def decrypt_chacha20_poly1305(
        self,
        encrypted: EncryptedData,
        *,
        additional_data: Bytes | None = None,
        call: Call | None = None,
    ) -> bytes:
        """`Client.decrypt_chacha20_poly1305` without blocking."""
        request = daily._decrypt(daily._CHACHA20_POLY1305, encrypted, additional_data)
        return daily._decrypted(encrypted, await self.send(request, call))

    async def find_by_name(self, name: str, *, call: Call | None = None) -> Found:
        """`Client.find_by_name` without blocking."""
        return daily._found(await self.send(daily._by_name(name), call))

    async def get_wrapped_key(
        self,
        key: str | Id,
        wrapping_key: str | Id,
        *,
        how: int | None = None,
        call: Call | None = None,
    ) -> bytes:
        """`Client.get_wrapped_key` without blocking."""
        request = daily._wrapped(key, wrapping_key, how)
        return daily._wrapped_key(wrapping_key, how, await self.send(request, call))

    async def get_private_key_seed(
        self, key: str | Id, *, call: Call | None = None
    ) -> bytes | None:
        """`Client.get_private_key_seed` without blocking."""
        return daily._seed(await self.send(daily._seed_of(key), call))

    async def get_protection(
        self, unique_identifier: str | Id, *, call: Call | None = None
    ) -> Protection:
        """`Client.get_protection` without blocking."""
        return daily._protection(
            await self.send(daily._protection_of(unique_identifier), daily._keeping(call))
        )

    async def post_quantum_readiness(self) -> PostQuantumReadiness:
        """`Client.post_quantum_readiness` without blocking, for the connection of the pool
        that is used."""
        readiness: PostQuantumReadiness = await _waited(
            self._submit(
                _READINESS,
                lambda pool, ticket, error: _lib().kmip_async_post_quantum_readiness(
                    pool, _COMPLETION, ticket, error
                ),
            )
        )
        return readiness

    async def retire(
        self, unique_identifier: str | Id, reason: Item | Structure, state: int | None = None
    ) -> DestroyResponse:
        """`Client.retire` without blocking: revokes the object if it is
        Active, then destroys it, through a connection of the pool, and
        returns the response to *Destroy*. A convenience of this library over
        standard operations, not an operation of KMIP: it sends the requests
        `Client.retire` lists, one after the other on one connection, each in
        a message of its own (so a `Batch` has no `retire`). The first
        request that fails raises its `KmipError`, and what was done stays
        done (Rust: `client.retire(id, reason)` on a client of
        `kmipkit::aio::Pool`)."""
        from .client import _retire_arguments

        why, known = _retire_arguments(reason, state)
        keep = _convert.Keep()
        try:
            identifier = _convert.id_pointer(unique_identifier, "unique_identifier")
            given = keep.item(why)
            future = self._submit(
                DestroyResponse,
                lambda pool, ticket, error: _lib().kmip_async_retire(
                    pool, identifier, given, known, _COMPLETION, ticket, error
                ),
            )
        finally:
            keep.wipe()
        response: DestroyResponse = await _waited(future)
        return response

    async def plan_purge(
        self,
        unique_identifier: str | Id,
        reason: Item | Structure | None = None,
        *,
        call: Call | None = None,
    ) -> PurgePlan:
        """`Client.plan_purge` without blocking, through a connection of the
        pool: it changes nothing. From 2.0.0 on."""
        keep = _convert.Keep()
        try:
            identifier, why, sent = _asked(unique_identifier, reason, call, keep)
            future = self._submit(
                PurgePlan,
                lambda pool, ticket, error: _lib().kmip_async_plan_purge(
                    pool, identifier, why, sent, _COMPLETION, ticket, error
                ),
            )
        finally:
            keep.wipe()
        plan: PurgePlan = await _waited(future)
        return plan

    async def purge(self, plan: PurgePlan, *, call: Call | None = None) -> Purged:
        """`Client.purge` without blocking: destroys the object of `plan` and
        has the server erase all trace of it, **for ever**, one request after
        the other on one connection of the pool. Read there what it cannot
        guarantee. To cancel the task sends no other step, and what was done
        stays done: the `__cause__` of the `CancelledError` is the `KmipError`
        that says it, in `values.done`. If the purge had just ended well it is an
        `AnswerKept`, which has what it did. With neither, make another
        plan, which says how the object is. From 2.0.0 on."""
        keep = _convert.Keep()
        try:
            told, sent = _planned(plan, call, keep)
            future = self._submit(
                Purged,
                lambda pool, ticket, error: _lib().kmip_async_purge(
                    pool, byref(told), sent, _COMPLETION, ticket, error
                ),
            )
        finally:
            keep.wipe()
        purged: Purged = await _waited(future, keeps=True)
        return purged

    async def rotate_key(self, key: str | Id, *, call: Call | None = None) -> RotatedKey:
        """`Client.rotate_key` without blocking: replaces a key, or a pair by its
        private key, with a new one that takes its name, over one connection of the
        pool. If its task is cancelled no other request is sent, and when the
        *Re-key* had been sent the `__cause__` of the `CancelledError` is the
        `KmipError` whose text says how to know whether there is a new key; if it
        had just ended well it is an `AnswerKept`, which has the answer. From 2.0.0
        on."""
        keep = _convert.Keep()
        try:
            old, sent = _convert.id_pointer(key, "key"), _convert.call_to_c(call, keep)
            future = self._submit(
                RotatedKey,
                lambda pool, ticket, error: _lib().kmip_async_rotate_key(
                    pool, old, sent, _COMPLETION, ticket, error
                ),
            )
        finally:
            keep.wipe()
        rotated: RotatedKey = await _waited(future, keeps=True)
        return rotated

    async def encapsulate_aes_key(
        self,
        public_key: str | Id,
        bits: int,
        information: Bytes,
        *,
        usage: int | None = None,
        call: Call | None = None,
    ) -> SharedKey:
        """`Client.encapsulate_aes_key` without blocking, over one connection of the
        pool. If its task is cancelled half way, what it had made stays in the server:
        its names begin with `kmipkit-kem-`. From 2.0.0 on."""
        given, keep = _kem._to_c(public_key, "public_key", None, (bits, information, usage, call))
        return await self._shared(_lib().kmip_async_encapsulate_aes_key, given, keep)

    async def decapsulate_aes_key(
        self,
        private_key: str | Id,
        encapsulated: Bytes,
        bits: int,
        information: Bytes,
        *,
        usage: int | None = None,
        call: Call | None = None,
    ) -> SharedKey:
        """`Client.decapsulate_aes_key` without blocking, over one connection of the
        pool. If its task is cancelled half way, what it had made stays in the server:
        its names begin with `kmipkit-kem-`. From 2.0.0 on."""
        if encapsulated is None:
            raise TypeError("encapsulated is bytes, not None")
        given, keep = _kem._to_c(
            private_key, "private_key", encapsulated, (bits, information, usage, call)
        )
        return await self._shared(_lib().kmip_async_decapsulate_aes_key, given, keep)

    async def _shared(
        self, function: Any, given: tuple[Any, ...], keep: _convert.Keep
    ) -> SharedKey:
        try:
            future = self._submit(
                SharedKey,
                lambda pool, ticket, error: function(pool, *given, _COMPLETION, ticket, error),
            )
        finally:
            keep.wipe()
        shared: SharedKey = await _waited(future)
        return shared

    async def wait_for(
        self,
        value: bytes,
        *,
        seconds: Time | None,
        every: Time | None = None,
        silence: Time | None = 60,
        call: Call | None = None,
    ) -> PollResponse:
        """`Client.wait_for` without blocking: each *Poll* takes a connection of
        the pool, and gives it back before the pause. To cancel the task stops
        the wait, and the `__cause__` of the `CancelledError` has what was
        done: a *Poll* there may have lost the answer. If the answer had just
        come it is an `AnswerKept`, which has it: the server gives it
        once. From 2.0.0 on."""
        from .operations import PollResponse

        data, wait, sent, keep = _convert.wait_to_c(value, seconds, every, silence, call)
        try:
            future = self._submit(
                PollResponse,
                lambda pool, ticket, error: _lib().kmip_async_wait_for(
                    pool, data.data, data.len, byref(wait), sent, _COMPLETION, ticket, error
                ),
            )
        finally:
            keep.wipe()
        response: PollResponse = await _waited(future, keeps=True)
        return response

    def batch(self) -> AsyncBatch:
        """An empty batch, to send with its `send`: several requests in one
        message. `AsyncBatch(pool, ...)` makes one with its options."""
        from .batch import AsyncBatch

        return AsyncBatch(self)

    def _new_async_batch(self) -> int:
        with self._life.call() as handle:
            batch: int = _lib().kmip_async_batch_new(handle)
            return batch

    async def detect_profile(self) -> DetectedProfile:
        """Asks the server what it is and which profile there is for it, as
        `Client.detect_profile` does: *Query* with *Query Server
        Information* through a connection of the pool, without blocking,
        and the profiles for the server's answer. Only a suggestion: the pool
        goes on as it was. A refusal of *Query*, or an answer that cannot be
        read, raises its `KmipError`."""
        detected: DetectedProfile = await _waited(
            self._submit(
                _DETECTED,
                lambda pool, ticket, error: _lib().kmip_async_detect_profile(
                    pool, _COMPLETION, ticket, error
                ),
            )
        )
        return detected

    def _validate(self, request: Request[Any], call: Call | None) -> None:
        _convert.check_request(request)
        keep = _convert.Keep()
        error = c_void_p()
        try:
            c_request = _convert.request_to_c(request, keep)
            c_call = _convert.call_to_c(call, keep)
            # It may be replaced while C is calling it.
            keep.alive.append(self._hooked)
            with self._life.call() as handle:
                status = _lib().kmip_async_request_validate(
                    handle, request.OPERATION, byref(c_request), c_call, byref(error)
                )
        finally:
            keep.wipe()
        check(status, error)

    def _preview(self, request: Request[Any], call: Call | None) -> str:
        _convert.check_request(request)
        keep = _convert.Keep()
        text = c_void_p()
        error = c_void_p()
        try:
            c_request = _convert.request_to_c(request, keep)
            c_call = _convert.call_to_c(call, keep)
            # It may be replaced while C is calling it.
            keep.alive.append(self._hooked)
            with self._life.call() as handle:
                status = _lib().kmip_async_request_preview(
                    handle,
                    request.OPERATION,
                    byref(c_request),
                    c_call,
                    byref(text),
                    byref(error),
                )
        finally:
            keep.wipe()
        check(status, error)
        return _take_string(text.value) or ""

    async def validate_request(self, request: Request[Any], call: Call | None = None) -> None:
        """Checks a request as the pool would send it, in the version it
        speaks, without sending it. It needs no connection: it neither opens
        one nor waits for one, and returns at once."""
        self._validate(request, call)

    async def preview_request(self, request: Request[Any], call: Call | None = None) -> str:
        """The message the pool would send for a request, as text without its
        secrets. Like `validate_request`, it needs no connection and returns
        at once."""
        return self._preview(request, call)


def _give_back(life: Life, _: list[Any]) -> None:
    """The finalizer of a client nobody refers to any more: it waits for
    nothing, and so frees where it runs."""
    life.finalize()


class AsyncClient(AsyncPool, AsyncInParts):
    """One connection of an `AsyncPool`, kept for several requests: what
    `await pool.acquire()` gives. It is a pool of one connection, with every
    method of one, until it is closed: at the end of an `async with` block, or
    with `close()`. One that is lost goes back when it is collected. From 1.5.0
    on.

    Its requests go one after the other, however many are sent at once. What is
    changed on it (a credential, the settings, the trace, the request hook) is
    its own, and ends when it goes back. If its connection is lost, or a
    request of it is cancelled half way, the next one opens another: what the
    server kept of the first, such as a session, is gone. `in_flight` counts
    the requests of the whole pool. Closing the pool closes it.
    """

    _pool: AsyncPool
    # What C calls the client, whose pool is `_life`.
    _c_client: int

    def __init__(self, *_: object) -> None:
        raise TypeError("an AsyncClient is what `await pool.acquire()` gives")

    @classmethod
    def _taken(cls, pool: AsyncPool, client: int, traced: _Given, hooked: _Given) -> AsyncClient:
        """The owner of `client`, on the thread of the pool."""
        library = _lib()

        def free(_: int) -> None:
            library.kmip_async_client_free(client)

        life = Life(library.kmip_async_client_pool(client), free, "client")
        try:
            self = cls.__new__(cls)
            self._keep(
                life,
                _give_back,
                pool._requests,
                traced.lent(),
                hooked.lent(),
            )
            self._pool = pool  # Freed after it.
            self._c_client = client
            with pool._lent_lock:
                if pool._life.closed:
                    raise ClosedError("the pool is closed")
                pool._lent.add(self)
        except BaseException:
            life.close()
            raise
        return self

    def close(self) -> None:
        """Gives the connection back to the pool, for others to use, once the
        requests of the client in flight have been answered: it does not wait
        for them. From any thread, a function the library calls included, but
        for the request hook that `validate_request` or `preview_request` of
        this client asks: `RuntimeError`. Then every method raises
        `ValueError`."""
        if self._life.close():
            self._finalizer.detach()
            self._let_go()

    async def aclose(self) -> None:
        """`close`, which waits only for a check of a request under way on another
        thread (`preview_request`), and then the event loop goes on meanwhile."""
        self._life.refuse_inside()
        if self._life.busy():
            await asyncio.to_thread(self.close)
        else:
            self.close()

    async def __aenter__(self) -> AsyncClient:
        return self


__all__ = ["AnswerKept", "AsyncClient", "AsyncPool", "AsyncTransport"]
