"""What can be changed on an `AsyncPool` while it is used, and the pool over
a transport of the program."""

from __future__ import annotations

import asyncio
import gc
import threading
import time
import weakref
from typing import Any

import pytest

import kmipkit
from kmipkit import (
    AsyncPool,
    Attributes,
    Call,
    Handler,
    Item,
    KmipError,
    Options,
    Pool,
    Refuse,
    Send,
    ServerError,
    Settings,
    Vendor,
    Verdict,
    aio,
)
from kmipkit.constants import (
    CredentialType,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    Encoding,
    ExtensionNames,
    HashingAlgorithm,
    KeyPurpose,
    MaskNames,
    ObjectType,
    Status,
    Tag,
    UnreadableAttributes,
    Version,
)
from kmipkit.operations import DiscoverVersionsRequest, GetRequest
from kmipkit.structures import CryptographicParameters
from kmipkit.vendors import Cosmian

from .conftest import Servers
from .test_origin_and_logs import run
from .test_request_hook import grouped
from .test_safety import clean, isolated, options


def echo(servers: Servers, **changes: Any) -> Options:
    """The server that answers each request with a failure whose message is
    the request as it arrived."""
    return Options(
        host="localhost",
        port=servers.echo_port,
        ca_file=servers.ca,
        certificate_file=servers.certificate,
        key_file=servers.key,
        encoding=Encoding.JSON,
        version=Version.V2_1,
        **changes,
    )


def test_common_pool_sends_by_itself(servers: Servers) -> None:
    with Pool(options(servers), 1) as pool:
        assert pool.send(DiscoverVersionsRequest()).protocol_versions
        assert (pool.idle, pool.in_use) == (1, 0)
    with Pool(echo(servers), 1) as pool:
        call = Call(client_correlation_value="by-the-pool")
        with pytest.raises(ServerError, match="by-the-pool"):
            pool.send(GetRequest(unique_identifier="a-key"), call)
        assert (pool.idle, pool.in_use) == (1, 0)


async def written(pool: AsyncPool) -> str:
    """A request of `pool`, as the echo server read it."""
    with pytest.raises(KmipError) as refused:
        await pool.create(
            object_type=ObjectType.SYMMETRIC_KEY,
            attributes=Attributes()
            .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
            .add_mask(Tag.CRYPTOGRAPHIC_USAGE_MASK, CryptographicUsageMask.ENCRYPT),
        )
    return refused.value.message


def user(name: str) -> Item:
    return Item.structure(
        Tag.CREDENTIAL,
        Item.enumeration(Tag.CREDENTIAL_TYPE, CredentialType.USERNAME_AND_PASSWORD),
        Item.structure(Tag.CREDENTIAL_VALUE, Item.text(Tag.USERNAME, name)),
    )


# ---------------------------------------------------------------------------
# Changing the pool
# ---------------------------------------------------------------------------


def test_what_is_changed_reaches_the_server_in_the_next_request(servers: Servers) -> None:
    async def main() -> None:
        async with await AsyncPool.connect(echo(servers), 2) as pool:
            assert "anastasia" not in await written(pool)
            pool.add_credential(user("anastasia"))
            assert "anastasia" in await written(pool)
            assert pool.remove_credential(user("anastasia"))
            assert not pool.remove_credential(user("anastasia"))
            by_default = await written(pool)
            assert "anastasia" not in by_default

            pool.set_settings(Settings(mask_names=MaskNames.NUMBER))
            assert await written(pool) != by_default
            pool.set_settings(Settings(unreadable_attributes=UnreadableAttributes.KEEP))
            # What is not said stays as it was.
            assert pool.settings() == Settings(
                mask_names=MaskNames.NUMBER, unreadable_attributes=UnreadableAttributes.KEEP
            )

            # The vendor's names are written from then on.
            extension = Call(
                extensions=[Item.structure(Cosmian.Tag.CERTIFICATE_ATTRIBUTES)],
                extension_names=ExtensionNames.BY_NAME,
            )
            request = kmipkit.operations.DiscoverVersionsRequest()
            with pytest.raises(KmipError) as refused:
                await pool.send(request, extension)
            assert "CertificateAttributes" not in refused.value.message
            pool.add_vendor(Vendor(Cosmian.PRODUCT))
            with pytest.raises(KmipError) as refused:
                await pool.send(request, extension)
            assert "CertificateAttributes" in refused.value.message

            # The checks of the client's.
            with pytest.raises(TypeError, match="a credential is an Item"):
                pool.add_credential("ana")  # type: ignore[arg-type]
            with pytest.raises(TypeError, match="expected Settings"):
                pool.set_settings(Call())  # type: ignore[arg-type]
            with pytest.raises(KmipError):
                pool.set_settings(Settings(text_reading=7))
            with pytest.raises(KmipError):
                pool.add_vendor("nobody we know")
        with pytest.raises(ValueError, match="closed"):
            pool.add_credential(user("ana"))

    asyncio.run(main())


def test_unreadable_attributes_are_kept_once_told(servers: Servers) -> None:
    async def main() -> None:
        async with await AsyncPool.connect(options(servers), 1) as pool:
            key = (
                await pool.create(
                    object_type=ObjectType.SYMMETRIC_KEY,
                    attributes=Attributes()
                    .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
                    .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
                )
            ).unique_identifier
            try:
                with pytest.raises(KmipError):
                    await pool.get_attributes(unique_identifier=key)
                pool.set_settings(Settings(unreadable_attributes=UnreadableAttributes.KEEP))
                kept = await pool.get_attributes(unique_identifier=key)
                assert len(kept.unread_attributes) == 1
            finally:
                await pool.destroy(unique_identifier=key)

    asyncio.run(main())


def test_the_trace_changes_while_requests_run(servers: Servers) -> None:
    """Each request calls the trace it had or one given later, never one
    replaced before it was sent; and those replaced are let go."""

    class Counter:
        def __init__(self) -> None:
            self.events = 0

        def __call__(self, event: kmipkit.Event) -> None:
            self.events += 1

    async def main() -> None:
        first = Counter()
        alive: list[weakref.ref[Counter]] = []
        async with await AsyncPool.connect(options(servers, trace=first), 2) as pool:
            await pool.discover_versions()
            assert first.events > 0
            for _ in range(40):
                requests = [asyncio.ensure_future(pool.discover_versions()) for _ in range(4)]
                await asyncio.sleep(0)
                counter = Counter()
                alive.append(weakref.ref(counter))
                pool.set_trace(counter)
                del counter
                await asyncio.gather(*requests)
            seen = first.events
            await pool.discover_versions()
            assert first.events == seen
            last = alive[-1]()
            assert last is not None and last.events > 0
            del last
            # Their requests were answered: only the trace in use is left.
            gc.collect()
            assert [reference() is not None for reference in alive] == [False] * 39 + [True]
            pool.set_trace(None)
            assert alive[-1]() is None
            await pool.discover_versions()
        assert first.events == seen

    asyncio.run(main())


def test_a_client_has_the_trace_of_when_it_was_lent(servers: Servers) -> None:
    """What the pool is given while a client waits is what the client has; what it
    is given later is not kept by the client."""

    class Counter:
        def __init__(self) -> None:
            self.events = 0

        def __call__(self, event: kmipkit.Event) -> None:
            self.events += 1

    async def main() -> None:
        async with await AsyncPool.connect(options(servers), 1) as pool:
            one = await pool.acquire()
            waiting = asyncio.ensure_future(pool.acquire())
            await asyncio.sleep(0.01)
            second = Counter()
            pool.set_trace(second)
            one.close()
            async with await waiting as client:
                replaced: list[weakref.ref[Counter]] = []
                for _ in range(20):
                    trace = Counter()
                    replaced.append(weakref.ref(trace))
                    pool.set_trace(trace)
                    del trace
                pool.set_trace(None)
                gc.collect()
                assert not any(reference() for reference in replaced)
                before = second.events
                await client.discover_versions()
                assert second.events > before

    asyncio.run(main())


class Judge:
    """A request hook that counts, in `asked`, what it is asked."""

    def __init__(self, asked: list[int], verdict: Verdict) -> None:
        self.asked = asked
        self.verdict = verdict

    def __call__(self, message: Item) -> Verdict:
        self.asked.append(1)
        return self.verdict


def test_the_hook_changes_while_requests_run(servers: Servers) -> None:
    """Each request is judged once, whichever hook the pool had; and those
    replaced are let go."""

    async def main() -> None:
        asked: list[int] = []
        first = Judge(asked, Send())
        alive = [weakref.ref(first)]
        pool = await AsyncPool.connect(options(servers, request_hook=first), 2)
        del first
        stop = threading.Event()
        checks: list[int] = []

        def check() -> None:
            # The hook is asked on this thread, while the other replaces it.
            while not stop.is_set():
                asyncio.run(pool.validate_request(DiscoverVersionsRequest()))
                checks.append(1)

        checking = asyncio.ensure_future(asyncio.to_thread(check))
        for _ in range(40):
            requests = [asyncio.ensure_future(pool.discover_versions()) for _ in range(4)]
            await asyncio.sleep(0)
            judge = Judge(asked, Send())
            alive.append(weakref.ref(judge))
            pool.set_request_hook(judge)
            del judge
            await asyncio.gather(*requests)
        stop.set()
        await checking
        assert len(asked) == 160 + len(checks)
        gc.collect()
        assert [reference() is not None for reference in alive] == [False] * 40 + [True]

        pool.set_request_hook(Judge(asked, Refuse("not now")))
        with pytest.raises(kmipkit.Refused, match="not now"):
            await pool.discover_versions()
        pool.set_request_hook(None)
        before = len(asked)
        await pool.discover_versions()
        assert len(asked) == before
        await pool.aclose()
        with pytest.raises(ValueError, match="closed"):
            pool.set_request_hook(None)

    asyncio.run(main())


def test_the_hook_of_a_pool_over_a_transport() -> None:
    """It has no options: it is given its hook later."""

    class Recording(InMemory):
        def __init__(self) -> None:
            super().__init__()
            self.seen: list[bytes] = []

        async def exchange(self, request: bytes) -> bytes:
            self.seen.append(request)
            return await super().exchange(request)

    async def main() -> None:
        transport = Recording()
        pool = await AsyncPool.over(transport, Version.V2_1)

        def closing(message: Item) -> Verdict:
            pool.close()
            return Send()

        pool.set_request_hook(closing)
        with pytest.raises(kmipkit.Refused, match="own thread"):
            await pool.query()
        assert transport.seen == []
        pool.set_request_hook(grouped)
        # The handler makes no keys: what it was sent is what counts.
        with pytest.raises(KmipError):
            await pool.create_aes_key(256, KeyPurpose.ENCRYPT)
        assert b"by-policy" in transport.seen[0]
        pool.set_request_hook(None)
        with pytest.raises(KmipError):
            await pool.create_aes_key(256, KeyPurpose.ENCRYPT)
        assert b"by-policy" not in transport.seen[1]
        await pool.aclose()

    asyncio.run(main())


def test_the_hook_of_a_pool_that_fails_is_let_go() -> None:
    hook = Judge([], Send())
    gone = weakref.ref(hook)
    with pytest.raises(KmipError):
        AsyncPool(Options(host="localhost", port=1, request_hook=hook), 1)
    del hook
    gc.collect()
    assert gone() is None


def test_a_request_in_flight_keeps_the_trace_it_had() -> None:
    async def main() -> None:
        transport = Held()
        pool = await AsyncPool.over(transport, Version.V2_1)
        old: list[kmipkit.Event] = []
        new: list[kmipkit.Event] = []
        pool.set_trace(old.append)
        request = asyncio.ensure_future(pool.discover_versions())
        await transport.asked.wait()
        before = len(old)
        pool.set_trace(new.append)
        gc.collect()
        transport.answer()
        await request
        assert len(old) > before and not new
        await pool.aclose()
        # A closed pool keeps nothing of a function it does not take.
        with pytest.raises(ValueError):
            pool.set_trace(new.append)
        with pytest.raises(ValueError):
            pool.set_request_hook(lambda _request: kmipkit.Send())
        assert not pool._held

    asyncio.run(main())


def test_the_trace_may_change_the_pool(servers: Servers) -> None:
    async def main() -> None:
        pool = await AsyncPool.connect(options(servers), 1)
        changed = threading.Event()

        def trace(event: kmipkit.Event) -> None:
            pool.set_trace(None)
            pool.add_credential(user("ana"))
            assert pool.remove_credential(user("ana"))
            changed.set()

        pool.set_trace(trace)
        await pool.discover_versions()
        assert changed.is_set()
        await pool.aclose()

    asyncio.run(main())


# ---------------------------------------------------------------------------
# A transport of the program
# ---------------------------------------------------------------------------


class InMemory:
    """Answers as a server in memory would, at once or after `wait`."""

    def __init__(self) -> None:
        self.handler = Handler()
        self.closed = 0
        self.loops: set[asyncio.AbstractEventLoop] = set()
        self.requests = 0

    async def exchange(self, request: bytes) -> bytes:
        self.loops.add(asyncio.get_running_loop())
        self.requests += 1
        await self.wait()
        response, _role = kmipkit.respond(self.handler, request)
        return response

    async def wait(self) -> None:
        return

    def close(self) -> None:
        self.loops.add(asyncio.get_running_loop())
        self.closed += 1


class Later(InMemory):
    """Answers when another thread says so."""

    async def wait(self) -> None:
        await asyncio.to_thread(time.sleep, 0.01)


class Held(InMemory):
    """Answers when `answer` is called."""

    def __init__(self) -> None:
        super().__init__()
        self.asked = asyncio.Event()
        self.answered = asyncio.Event()
        self.cancelled = False

    def answer(self) -> None:
        self.answered.set()

    async def wait(self) -> None:
        self.asked.set()
        try:
            await self.answered.wait()
        except asyncio.CancelledError:
            self.cancelled = True
            raise


@pytest.mark.parametrize("kind", [InMemory, Later])
@pytest.mark.parametrize("version", [None, Version.V2_1])
def test_a_pool_over_a_transport(kind: type[InMemory], version: int | None) -> None:
    async def main() -> None:
        transport = kind()
        # From inside the loop the transport runs on, the version asked too.
        pool = await asyncio.wait_for(AsyncPool.over(transport, version), 30)
        assert transport.requests == (1 if version is None else 0)
        assert (pool.size, pool.idle) == (1, 1)
        if version:
            assert pool.version == version
        answers = await asyncio.gather(*(pool.query() for _ in range(5)))
        assert len(answers) == 5
        assert transport.closed == 0
        await pool.aclose()
        assert transport.closed == 1
        assert transport.loops == {asyncio.get_running_loop()}

    asyncio.run(main())


def test_a_failed_exchange_closes_the_transport() -> None:
    class Broken(InMemory):
        async def wait(self) -> None:
            raise ConnectionResetError("the tunnel is down")

    class Wrong(InMemory):
        async def exchange(self, request: bytes) -> bytes:
            return 16  # type: ignore[return-value]

    async def main() -> None:
        for transport, said in ((Broken(), "the tunnel is down"), (Wrong(), "AsyncTransport")):
            async with await AsyncPool.over(transport, Version.V2_1) as pool:
                with pytest.raises(kmipkit.ConnectionFailure, match=said):
                    await pool.discover_versions()
                # Closed before the request was told, and never opened again.
                assert transport.closed == 1
                before = transport.requests
                with pytest.raises(kmipkit.ConnectionFailure):
                    await pool.discover_versions()
                assert transport.requests == before
            assert transport.closed == 1
        # While the version is asked.
        broken = Broken()
        with pytest.raises(kmipkit.ConnectionFailure, match="the tunnel is down"):
            await AsyncPool.over(broken)
        assert broken.closed == 1

    asyncio.run(main())


def test_a_transport_that_is_asked_does_not_close_its_pool() -> None:
    """Closing the pool waits for the thread that is in the transport, whichever that is."""
    refused: list[RuntimeError] = []
    closes: list[AsyncPool] = []

    class Asked(InMemory):
        @property
        def tls_details(self) -> None:
            for pool in closes:
                with pytest.raises(RuntimeError) as raised:
                    pool.close()
                refused.append(raised.value)

    async def main() -> None:
        pool = await AsyncPool.over(Asked(), Version.V2_1)
        client = await pool.acquire()
        closes.append(pool)
        await asyncio.wait_for(asyncio.to_thread(lambda: client.tls_details), 20)
        assert len(refused) == 1
        closes.clear()
        await pool.aclose()

    asyncio.run(main())


def test_a_transport_is_closed_with_its_pool_whatever_is_kept() -> None:
    """Data in parts and a client outlive their pool; what the transport needs does not have to."""
    sha256 = CryptographicParameters(hashing_algorithm=HashingAlgorithm.SHA_256)

    async def main() -> None:
        for given_back in ("parts, client", "client, parts", "collector"):
            transport = InMemory()
            pool = await AsyncPool.over(transport, Version.V2_1)
            client = await pool.acquire()
            parts = client.hash_parts(sha256)
            await parts.add(b"one")
            await pool.aclose()
            await asyncio.sleep(0)
            assert transport.closed == 1, given_back
            with pytest.raises(ValueError):
                await parts.finish()
            if given_back == "parts, client":
                parts.close()
                client.close()
            elif given_back == "client, parts":
                client.close()
                parts.close()
            del parts, client
            gc.collect()
            await asyncio.sleep(0)
            assert (transport.closed, transport.requests) == (1, 0), given_back
        # All of it left to the collector, which chooses the order.
        transport = InMemory()
        pool = await AsyncPool.over(transport, Version.V2_1)
        client = await pool.acquire()
        lost: dict[str, Any] = {"pool": pool, "parts": client.hash_parts(sha256)}
        lost["cycle"] = lost
        del pool, client, lost
        ends = time.monotonic() + 20
        while transport.closed == 0 and time.monotonic() < ends:
            gc.collect()
            await asyncio.sleep(0.001)
        assert transport.closed == 1

    asyncio.run(main())


def test_an_exchange_that_never_answers_runs_out_of_time() -> None:
    async def main() -> None:
        transport = Held()
        async with await AsyncPool.over(transport, Version.V2_1) as pool:
            with pytest.raises(kmipkit.TimeoutFailure):
                await pool.discover_versions(call=Call(exchange_timeout=0.05))
            assert transport.closed == 1
            await asyncio.sleep(0)
            assert transport.cancelled
        assert transport.closed == 1

    asyncio.run(main())


async def _why_cancelled(task: asyncio.Future[Any]) -> tuple[Status, bool]:
    """What the `CancelledError` of a task says of its request."""
    with pytest.raises(asyncio.CancelledError) as raised:
        await task
    cause = raised.value.__cause__
    assert isinstance(cause, kmipkit.KmipError)
    return Status(cause.kind), cause.nothing_was_sent


def test_a_cancelled_request_is_abandoned() -> None:
    async def main() -> None:
        transport = Held()
        async with await AsyncPool.over(transport, Version.V2_1) as pool:
            under_way = asyncio.ensure_future(pool.discover_versions())
            await transport.asked.wait()
            waiting = asyncio.ensure_future(pool.discover_versions())
            await asyncio.sleep(0)
            waiting.cancel()
            assert await _why_cancelled(waiting) == (Status.CANCELLED, True)
            assert transport.closed == 0
            under_way.cancel()
            assert await _why_cancelled(under_way) == (Status.CANCELLED, False)
        # Closed without waiting for the answer, which nobody told.
        assert (transport.closed, transport.requests) == (1, 1)
        assert transport.cancelled

    asyncio.run(asyncio.wait_for(main(), 30))


def test_an_answer_after_the_pool_is_closed_is_dropped() -> None:
    """One that does not let itself be cancelled answers too late."""

    class Stubborn(Held):
        late = False

        async def wait(self) -> None:
            try:
                await super().wait()
            except asyncio.CancelledError:
                await self.answered.wait()
                self.late = True

    async def main() -> None:
        transport = Stubborn()
        pool = await AsyncPool.over(transport, Version.V2_1)
        with pytest.raises(kmipkit.TimeoutFailure):
            await pool.discover_versions(call=Call(exchange_timeout=0.05))
        await pool.aclose()
        transport.answer()
        while not transport.late:
            await asyncio.sleep(0.01)
        await asyncio.sleep(0.01)
        assert transport.closed == 1

    asyncio.run(main())


def test_every_reply_is_given_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """Whatever becomes of the exchange: answered, failed, cancelled, or lost
    with its loop before it ran or while it waited."""
    given: list[int] = []

    class Library:
        def __getattr__(self, name: str) -> Any:
            return getattr(real(), name)

        def kmip_async_reply_set(self, reply: int, data: Any, size: int) -> None:
            given.append(reply)

        def kmip_async_reply_fail(self, reply: int | None, reason: bytes) -> None:
            if reply is not None:
                given.append(reply)

    real = aio._lib
    monkeypatch.setattr(aio, "_lib", Library)
    monkeypatch.setattr(kmipkit.client, "_lib", Library)

    def lost(steps: int) -> None:
        loop = asyncio.new_event_loop()
        try:
            transport = Held()
            carrier = aio._Carrier(transport, loop)
            loop.call_soon_threadsafe(carrier.start, b"request", aio._Reply(7))
            for _ in range(steps):
                loop.run_until_complete(asyncio.sleep(0))
            if steps:
                # What `asyncio.run` does at its end.
                tasks = asyncio.all_tasks(loop)
                for task in tasks:
                    task.cancel()
                loop.run_until_complete(asyncio.gather(*tasks, return_exceptions=True))
            transport.close = lambda: None  # type: ignore[method-assign]
        finally:
            loop.close()
        del carrier

    for steps in (0, 2):
        lost(steps)
        gc.collect()
        assert given == [7]
        given.clear()

    reply = aio._Reply(8)
    reply.give(b"answer")
    reply.fail(RuntimeError("too late"))
    del reply
    assert given == [8]


def test_close_on_the_loop_of_the_transport_is_refused() -> None:
    async def main() -> None:
        transport = InMemory()
        pool = await AsyncPool.over(transport, Version.V2_1)
        with pytest.raises(RuntimeError, match="aclose"):
            pool.close()
        await pool.aclose()
        assert transport.closed == 1

    asyncio.run(main())


def test_an_exchange_does_not_close_its_pool() -> None:
    """Nor a task it starts: it would wait for itself."""
    refused: list[str] = []

    class Closing(InMemory):
        pool: AsyncPool

        async def wait(self) -> None:
            for close in (self.pool.aclose, lambda: asyncio.create_task(self.pool.aclose())):
                try:
                    await asyncio.wait_for(close(), 10)
                except RuntimeError as error:
                    refused.append(str(error))

    async def main() -> None:
        transport = Closing()
        async with await AsyncPool.over(transport, Version.V2_1) as pool:
            transport.pool = pool
            assert await pool.query()

    asyncio.run(main())
    assert len(refused) == 2 and all("an exchange of its transport" in text for text in refused)


def test_the_transport_of_a_loop_that_is_stopped_is_closed() -> None:
    """The loop runs nothing more: what is left to it would not be done."""

    class Closed(InMemory):
        def close(self) -> None:
            self.closed += 1

    loop = asyncio.new_event_loop()
    try:
        transport = Closed()
        pool = loop.run_until_complete(AsyncPool.over(transport, Version.V2_1))
        pool.close()
        assert transport.closed == 1
    finally:
        loop.close()


def test_a_pool_whose_loop_is_gone(servers: Servers) -> None:
    """Its requests fail at once, its transport is closed once, and nothing
    is said on the standard error."""
    result = isolated(
        """
        import asyncio
        class Transport:
            closed = 0
            async def exchange(self, request):
                raise AssertionError("no loop runs it")
            def close(self):
                self.closed += 1
                try:
                    pool.close()
                except RuntimeError as error:
                    print("refused:", "own thread" in str(error))
        transport = Transport()
        pool = asyncio.run(AsyncPool.over(transport, Version.V2_1))
        async def ask():
            try:
                await pool.discover_versions()
            except ConnectionFailure as error:
                print("loop is closed" in str(error))
        asyncio.run(ask())
        pool.close()
        print(transport.closed)
        """,
        timeout=60,
    )
    assert clean(result).split() == ["refused:", "True", "True", "1"]
    assert not result.stderr


def test_a_forgotten_pool_closes_its_transport() -> None:
    """Also when its transport and its trace refer to it."""

    def refers_to(what: object) -> Any:
        return lambda event: what

    async def main() -> None:
        transport = InMemory()
        pool = await AsyncPool.over(transport, Version.V2_1)
        transport.pool = pool  # type: ignore[attr-defined]
        pool.set_trace(refers_to(transport))
        await pool.discover_versions()
        gone = weakref.ref(pool)
        closed = asyncio.Event()
        transport.close = closed.set  # type: ignore[method-assign]
        del pool, transport
        # The entry of the request goes a moment after its answer is handed over.
        for _ in range(500):
            gc.collect()
            if gone() is None:
                break
            await asyncio.sleep(0.01)
        assert gone() is None
        await asyncio.wait_for(closed.wait(), 30)

    asyncio.run(main())


def test_a_handler_of_the_logs_does_not_close_the_pool() -> None:
    """The lines of a request come on the thread of the pool, which closing it
    waits for. In a process of its own, which ends if they wait for each other."""
    out, err = run("""
import asyncio, faulthandler, logging, threading, kmipkit
faulthandler.dump_traceback_later(20, exit=True)
class LoopBack:
    async def exchange(self, request):
        return kmipkit.respond(kmipkit.Handler(), request)[0]
said = set()
async def main():
    pool = await kmipkit.AsyncPool.over(LoopBack(), kmipkit.constants.Version.V2_1)
    class Closes(logging.Handler):
        def emit(self, record):
            try:
                pool.close()
                said.add("closed")
            except RuntimeError as refused:
                said.add(str(refused).partition(":")[0])
    logging.getLogger("kmipkit").addHandler(Closes())
    kmipkit.enable_logging("trace")
    await pool.query()
    kmipkit.disable_logging()
    await pool.aclose()
asyncio.run(main())
print(*said)
""")
    assert (out, err) == (["the pool cannot be closed on its own thread"], "")


@pytest.mark.parametrize("change", ["set_trace", "set_request_hook"])
def test_a_change_that_finds_the_pool_closing_says_so(servers: Servers, change: str) -> None:
    pool = AsyncPool(options(servers), 1)
    call = pool._life.call
    closing = threading.Thread(target=pool.close)

    def closed_first() -> Any:
        closing.start()
        # It frees the pool, and forgets its functions after this.
        closing.join(1)
        assert pool.closed
        return call()

    pool._life.call = closed_first  # type: ignore[method-assign]
    with pytest.raises(ValueError, match="closed"):
        getattr(pool, change)(lambda _: None)
    closing.join(30)
    assert not closing.is_alive() and pool._held == []
