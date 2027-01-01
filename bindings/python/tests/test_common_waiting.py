"""The common tests (test_common_cases.py) of the calls of several requests:
waiting for a deferred answer, and what is left when one stops half way."""

from __future__ import annotations

import asyncio
import signal
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from typing import Any

import pytest

from kmipkit import (
    AnswerKept,
    AsyncPool,
    Call,
    Client,
    Done,
    KmipError,
    Options,
    Pending,
    Pool,
    Retry,
    aio,
    byok,
)
from kmipkit.constants import (
    AsynchronousIndicator,
    Cloud,
    KeyPurpose,
    ObjectType,
    Operation,
    Version,
)
from kmipkit.operations import CreateResponse, LocateRequest, PollResponse

from .cases import rows
from .conftest import Servers
from .test_envelope import options


def to(servers: Servers, script: str) -> Options:
    """The options for a new server that fails as `script` says."""
    given = options(servers)
    given.port = servers.script(script)
    given.version = Version.V2_1
    return given


def waited(
    servers: Servers, script: str, **told: Any
) -> list[tuple[PollResponse | KmipError, int]]:
    """What waiting for the key that a server of `script` answers later ends in,
    with a client, a pool and an asynchronous pool, and how many *Poll*s that
    server was sent."""

    async def later(options: Options, value: bytes) -> PollResponse:
        async with AsyncPool(options, 1) as pool:
            return await pool.wait_for(value, **told)

    ends = []
    for way in range(3):
        given = to(servers, script)
        given.retry = Retry(attempts=2, delay=0, also=[Operation.POLL])
        optional = Call(asynchronous=AsynchronousIndicator.OPTIONAL)
        with Client(given) as client, Pool(given, 1) as pool:
            with pytest.raises(Pending) as asked:
                client.create_aes_key(256, KeyPurpose.ENCRYPT, call=optional)
            value = asked.value.correlation_value
            try:
                end: PollResponse | KmipError = (
                    client.wait_for(value, **told)
                    if way == 0
                    else pool.wait_for(value, **told)
                    if way == 1
                    else asyncio.run(later(given, value))
                )
            except KmipError as error:
                end = error
        assert given.port is not None
        ends.append((end, servers.sent(given.port, "Poll")))
    return ends


def test_common_wait_gives_the_answer(servers: Servers) -> None:
    for script, polls in rows("wait_gives_the_answer"):
        for polled, sent in waited(servers, script, seconds=5, every=0.005):
            assert isinstance(polled, PollResponse)
            assert CreateResponse.from_poll(polled, Version.V2_1).unique_identifier
            assert sent == int(polls)


def test_common_wait_ends_with_the_value(servers: Servers) -> None:
    for script, value in rows("wait_ends_with_the_value"):
        # A machine that stops while the last Poll is under way makes it one whose
        # answer may be lost: tried again, five times at most.
        for _ in range(5):
            ends = waited(servers, script, seconds=0.5, every=0.005)
            if all(isinstance(error, Pending) for error, _ in ends):
                break
        for error, _ in ends:
            assert isinstance(error, Pending)
            assert error.correlation_value.hex() == value


def test_common_wait_says_a_lost_answer(servers: Servers) -> None:
    for script, value, polls in rows("wait_says_a_lost_answer"):
        for error, sent in waited(servers, script, seconds=5, every=0.005):
            assert isinstance(error, KmipError) and error.values is not None
            values = error.values
            assert (error.correlation_value.hex(), sent) == (value, int(polls))
            assert (values.interrupted, values.during) == (True, Operation.POLL)
            assert values.done == (Done(operation=Operation.POLL, object=None, sure=False),)
            assert (values.left, values.may_repeat) == ((), False)


def test_common_wait_of_zero(servers: Servers) -> None:
    for script, end in rows("wait_of_zero"):
        for polled, sent in waited(servers, script, seconds=0):
            assert isinstance(polled, PollResponse if end == "answer" else Pending)
            assert sent == 1
    given = to(servers, "Create:Defers:0")
    assert given.port is not None
    with Client(given) as client, Pool(given, 1) as pool:
        for of in (client, pool):
            for wrong in (
                {"seconds": 1, "every": 0},
                {"seconds": 1, "silence": -1},
            ):
                with pytest.raises(ValueError, match="above 0"):
                    of.wait_for(b"value", **wrong)  # type: ignore[arg-type]
            with pytest.raises(Pending) as ended:
                of.wait_for(b"value", seconds=-1e-9)
            assert ended.value.correlation_value == b"value"
        assert servers.sent(given.port, "Poll") == 0


@pytest.fixture
def interruptible() -> Iterator[None]:
    """Ctrl+C as in a terminal: what is started in the background ignores it."""
    before = signal.signal(signal.SIGINT, signal.default_int_handler)
    yield
    signal.signal(signal.SIGINT, before)


@pytest.mark.usefixtures("interruptible")
def test_common_wait_stopped_keeps_the_value(servers: Servers) -> None:
    for script, value in rows("wait_stopped_keeps_the_value"):
        given = to(servers, script)
        optional = Call(asynchronous=AsynchronousIndicator.OPTIONAL)
        with Client(given) as client, Pool(given, 1) as pool:
            with pytest.raises(Pending) as asked:
                client.create_aes_key(256, KeyPurpose.ENCRYPT, call=optional)
            told = asked.value.correlation_value
            assert told.hex() == value
            for of in (client, pool):
                began = time.monotonic()
                # Ctrl+C, whose handler is of Python and of the main thread.
                stop = threading.Timer(0.03, signal.raise_signal, [signal.SIGINT])
                stop.start()
                with pytest.raises(KeyboardInterrupt) as stopped:
                    of.wait_for(told, seconds=None, every=0.01)
                stop.join()
                assert time.monotonic() - began < 5
                assert repr(told) in stopped.value.__notes__[0]
                with pytest.raises(Pending):
                    of.wait_for(told, seconds=0)

        async def cancelled(given: Options, told: bytes) -> None:
            async with AsyncPool(given, 1) as pool:
                waiting = asyncio.ensure_future(pool.wait_for(told, seconds=None, every=0.01))
                await asyncio.sleep(0.03)
                waiting.cancel()
                with pytest.raises(asyncio.CancelledError) as raised:
                    await waiting
                error = raised.value.__cause__
                assert isinstance(error, KmipError) and error.values is not None
                assert error.values.interrupted and error.correlation_value == told
                with pytest.raises(Pending):
                    await pool.wait_for(told, seconds=0)

        asyncio.run(cancelled(given, told))


def test_common_interrupted_says_what_is_left(servers: Servers) -> None:
    for script, during, said in rows("interrupted_says_what_is_left"):
        with Client(to(servers, script)) as client:
            key = client.create_aes_key(256, KeyPurpose.ENCRYPT).unique_identifier
            assert key is not None
            public = (servers.ca.parent / "wrapping-key.pem").read_bytes()
            with pytest.raises(KmipError) as raised:
                byok.wrap(client, key, Cloud.AWS, public)
        values = raised.value.values
        assert values is not None
        assert (values.interrupted, values.during, values.may_repeat) == (True, int(during), False)
        assert values.done == ()
        (left,) = values.left
        assert (left.sure, left.object is not None) == (said == "yes", said == "yes")
        assert left.object_type == ObjectType.PUBLIC_KEY
        assert left.name is not None and left.name.startswith("kmipkit-byok-")
        assert left.why


def test_what_is_marked_as_once_is_not_sent_again(servers: Servers) -> None:
    given = to(servers, "Locate:LostAfter,Locate:LostAfter,Locate:LostAfter")
    given.retry = Retry(attempts=2, delay=0)
    port = given.port
    assert port is not None

    async def asked() -> None:
        async with AsyncPool(given, 1) as pool:
            with pytest.raises(KmipError):
                await pool.send(LocateRequest(), call=Call(_send_once=True))
            batch = pool.batch()
            batch.locate()
            batch._send_once = True
            with pytest.raises(KmipError):
                await batch.send()
            assert servers.sent(port, "Locate") == 2
            await pool.locate()
        assert servers.sent(port, "Locate") == 4

    asyncio.run(asked())


def test_a_cancellation_has_the_answer_that_had_come(
    servers: Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The server gives the answer to a *Poll* once: the cancellation goes up, and has the
    one that the library had, whether the loop had given it to the task or not yet."""

    async def before_the_loop(pool: AsyncPool, value: bytes) -> None:
        waiting = asyncio.ensure_future(pool.wait_for(value, seconds=None, every=0.005))
        await asyncio.sleep(0)
        # Meanwhile the loop does nothing, and the answer comes.
        time.sleep(0.5)
        waiting.cancel("enough")
        try:
            await waiting
        finally:
            assert waiting.cancelled()

    async def before_the_task(pool: AsyncPool, value: bytes) -> None:
        settle = aio._settle
        waiting = asyncio.ensure_future(pool.wait_for(value, seconds=None, every=0.005))

        def and_then_cancel(future: Any, outcome: Any) -> None:
            settle(future, outcome)
            waiting.cancel("enough")

        with monkeypatch.context() as patched:
            patched.setattr(aio, "_settle", and_then_cancel)
            await waiting

    async def straight(pool: AsyncPool, value: bytes) -> None:
        task = asyncio.current_task()
        assert task is not None
        # When the loop goes on, first it cancels this, and then gives the answer.
        asyncio.get_running_loop().call_soon(time.sleep, 0.5)
        asyncio.get_running_loop().call_soon(task.cancel, "enough")
        try:
            await pool.wait_for(value, seconds=None, every=0.005)
        finally:
            assert task.cancelling() == 1
            task.uncancel()

    async def within_a_time(pool: AsyncPool, value: bytes) -> None:
        asyncio.get_running_loop().call_soon(time.sleep, 0.5)
        try:
            async with asyncio.timeout(0.2):
                await pool.wait_for(value, seconds=None, every=0.005)
        except TimeoutError as late:
            assert late.__cause__ is not None
            raise late.__cause__ from late.__cause__.__cause__
        except asyncio.CancelledError:
            pytest.fail("a time that ended is a cancellation that nobody asked for")

    for cancelled in (before_the_loop, before_the_task, straight, within_a_time):
        given = to(servers, "Create:Defers:0")
        with Client(given) as client, pytest.raises(Pending) as asked:
            client.create_aes_key(
                256,
                KeyPurpose.ENCRYPT,
                call=Call(asynchronous=AsynchronousIndicator.OPTIONAL),
            )

        async def main(
            how: Callable[[AsyncPool, bytes], Awaitable[None]], given: Options, value: bytes
        ) -> None:
            async with AsyncPool(given, 1) as pool:
                with pytest.raises(asyncio.CancelledError) as raised:
                    await how(pool, value)
                # `asyncio.timeout` of Python 3.11 knows a cancellation by its exact type.
                assert type(raised.value) is asyncio.CancelledError
                kept = raised.value.__cause__
                assert isinstance(kept, AnswerKept)
                polled = kept.answer
                assert isinstance(polled, PollResponse)
                assert CreateResponse.from_poll(polled, Version.V2_1).unique_identifier
                if how is not within_a_time:
                    assert raised.value.args == ("enough",)

        asyncio.run(main(cancelled, given, asked.value.correlation_value))
