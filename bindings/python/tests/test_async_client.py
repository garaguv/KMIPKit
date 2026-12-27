"""One connection of an `AsyncPool` kept for several requests, and what the
program encodes itself."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import threading

import pytest

import kmipkit
from kmipkit import (
    AsyncClient,
    AsyncPool,
    Batch,
    Call,
    Client,
    Event,
    Item,
    Refuse,
)
from kmipkit.constants import Encoding, Operation, QueryFunction, Status, Tag, Version
from kmipkit.operations import QueryRequest

from .conftest import Servers
from .test_async_changes import Held, _why_cancelled, user, written
from .test_async_changes import echo as echoing
from .test_safety import clean, isolated, options

QUERY = QueryRequest(query_functions=[QueryFunction.QUERY_OPERATIONS])


async def all_back(pool: AsyncPool) -> None:
    """The pool has all its connections: each can be had again."""
    for _ in range(3000):
        if pool.in_use == 0:
            break
        await asyncio.sleep(0.01)
    assert pool.in_use == 0
    for client in [await pool.acquire() for _ in range(pool.size)]:
        client.close()


def test_closing_a_client_leaves_the_loop_to_others(servers: Servers) -> None:
    """Its hook, on another thread, may wait for something of the loop."""
    asked, go_on = threading.Event(), threading.Event()

    def hook(message: Item) -> kmipkit.Send:
        asked.set()
        assert go_on.wait(20)
        return kmipkit.Send()

    async def main() -> None:
        async with await AsyncPool.connect(options(servers), 1) as pool:
            client = await pool.acquire()
            client.set_request_hook(hook)
            checking = asyncio.ensure_future(
                asyncio.to_thread(lambda: asyncio.run(client.validate_request(QUERY)))
            )
            while not asked.is_set():
                await asyncio.sleep(0.01)
            asyncio.get_running_loop().call_later(0.1, go_on.set)
            await asyncio.wait_for(client.aclose(), 10)
            await checking
            assert client.closed

    asyncio.run(main())


def test_a_batch_goes_only_to_its_pool(servers: Servers) -> None:
    async def main() -> None:
        async with (
            await AsyncPool.connect(options(servers), 1) as pool,
            await AsyncPool.connect(options(servers), 1) as other,
        ):
            batch = pool.batch()
            asked = batch.add(QUERY)
            with pytest.raises(kmipkit.InvalidArgument, match="another pool") as refused:
                await other.send_batch(batch)
            assert refused.value.nothing_was_sent
            async with await pool.acquire() as client:
                assert (await client.send_batch(batch)).get(asked).operations

    asyncio.run(main())


def test_one_connection_for_several_requests(servers: Servers) -> None:
    traced: list[Event] = []

    async def main() -> None:
        async with await AsyncPool.connect(options(servers, pool_wait_ms=50), 1) as pool:
            async with await pool.acquire() as client:
                assert (pool.in_use, client.size, client.version) == (1, 1, pool.version)
                client.set_trace(traced.append)
                answers = await asyncio.gather(
                    client.send(QUERY), client.query(query_functions=QUERY.query_functions)
                )
                assert all(each.operations for each in answers)
                batch = client.batch()
                asked = batch.add(QUERY)
                assert (await client.send_batch(batch)).get(asked).operations
                assert traced

                # The only connection is taken, for the pool and for the client.
                with pytest.raises(kmipkit.PoolTimeout):
                    await pool.acquire()
                with pytest.raises(kmipkit.InvalidArgument):
                    await client.acquire()
            assert client.closed
            client.close()
            with pytest.raises(kmipkit.ClosedError):
                await client.send(QUERY)
            before = len(traced)
            assert (await pool.send(QUERY)).operations
            assert len(traced) == before
            await all_back(pool)

            last = await pool.acquire()
            under_way = asyncio.ensure_future(last.send(QUERY))
            await asyncio.sleep(0)
        # Closing the pool closes those it lent, and what is in flight ends.
        assert last.closed
        assert (await under_way).operations
        with pytest.raises(kmipkit.ClosedError):
            await pool.acquire()

    asyncio.run(main())
    with pytest.raises(TypeError, match="acquire"):
        AsyncClient()


def test_what_is_changed_on_it_is_its_own(servers: Servers) -> None:
    async def main() -> None:
        async with await AsyncPool.connect(echoing(servers), 1) as pool:
            pool.set_request_hook(lambda _: Refuse("nothing leaves"))
            async with await pool.acquire() as client:
                # It starts with what the pool has.
                with pytest.raises(kmipkit.Refused):
                    await client.send(QUERY)
                pool.set_request_hook(None)
                client.set_request_hook(None)
                client.add_credential(user("anastasia"))
                assert "anastasia" in await written(client)
            assert "anastasia" not in await written(pool)

    asyncio.run(main())


def test_one_nobody_waits_for_goes_back(servers: Servers) -> None:
    async def main() -> None:
        async with await AsyncPool.connect(options(servers), 2) as pool:
            for turn in range(200):
                asked = asyncio.ensure_future(pool.acquire())
                for _ in range(turn % 7):
                    await asyncio.sleep(0)
                await asyncio.sleep(turn / 1_000_000)
                asked.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    (await asked).close()
            # One that was got and lost.
            assert not (await pool.acquire()).closed
            gc.collect()
            await all_back(pool)

    asyncio.run(main())


def test_closed_by_a_function_the_library_calls(servers: Servers) -> None:
    async def main() -> None:
        async with await AsyncPool.connect(options(servers), 1) as pool:
            client = await pool.acquire()

            def close(_: Event) -> None:
                client.close()

            client.set_trace(close)
            assert (await client.send(QUERY)).operations
            assert client.closed
            await all_back(pool)

    asyncio.run(main())


def test_one_left_open_does_not_stop_the_exit(servers: Servers) -> None:
    program = """
        import asyncio
        from kmipkit import AsyncPool

        async def main():
            global pool, client
            pool = await AsyncPool.connect(options(), 1)
            client = await pool.acquire()

        asyncio.run(main())
        print("done")
    """
    assert clean(isolated(program, servers)).split() == ["done"]


def encoded() -> bytes:
    return Item.structure(
        Tag.REQUEST_MESSAGE,
        Item.structure(
            Tag.REQUEST_HEADER,
            Item.structure(
                Tag.PROTOCOL_VERSION,
                Item.integer(Tag.PROTOCOL_VERSION_MAJOR, 2),
                Item.integer(Tag.PROTOCOL_VERSION_MINOR, 1),
            ),
            Item.integer(Tag.BATCH_COUNT, 1),
        ),
        Item.structure(
            Tag.BATCH_ITEM,
            Item.enumeration(Tag.OPERATION, Operation.QUERY),
            Item.structure(Tag.REQUEST_PAYLOAD),
        ),
    ).encode(Encoding.TTLV)


def test_a_message_already_encoded(servers: Servers) -> None:
    message = encoded()
    with Client(options(servers)) as client:
        for call in (None, Call(exchange_timeout_ms=30_000)):
            assert Item.decode(client.exchange(message, call)).tag == Tag.RESPONSE_MESSAGE
        with pytest.raises(kmipkit.InvalidRequest):
            client.exchange(message, Call(client_correlation_value="order-1"))
        with pytest.raises(TypeError, match="message"):
            client.exchange("no")  # type: ignore[arg-type]
    with (
        Client(options(servers, request_hook=lambda _: Refuse("nothing leaves"))) as client,
        pytest.raises(kmipkit.Refused),
    ):
        client.exchange(message)

    async def main() -> None:
        async with await AsyncPool.connect(options(servers), 1) as pool:
            answer = await pool.exchange(bytearray(message))
            assert Item.decode(answer).tag == Tag.RESPONSE_MESSAGE

    asyncio.run(main())


def test_a_cancelled_one_says_whether_it_was_sent() -> None:
    async def main() -> None:
        transport = Held()
        async with await AsyncPool.over(transport, Version.V2_1) as pool:
            client = await pool.acquire()
            under_way = asyncio.ensure_future(client.exchange(encoded()))
            await transport.asked.wait()
            for asked in (pool.exchange(encoded()), client.exchange(encoded()), pool.acquire()):
                waiting = asyncio.ensure_future(asked)
                await asyncio.sleep(0)
                waiting.cancel()
                assert await _why_cancelled(waiting) == (Status.CANCELLED, True)
            under_way.cancel()
            assert await _why_cancelled(under_way) == (Status.CANCELLED, False)
            client.close()

    asyncio.run(asyncio.wait_for(main(), 30))


def test_a_payload_of_the_program_for_an_operation_of_kmip(servers: Servers) -> None:
    def versions(answer: Item) -> bool:
        return answer.child(Tag.PROTOCOL_VERSION) is not None

    with Client(options(servers, version=Version.V2_1)) as client:
        assert versions(client.send_operation(Operation.DISCOVER_VERSIONS))
        batch = client.batch()
        asked = batch.add_operation(Operation.DISCOVER_VERSIONS)
        assert versions(client.send_batch(batch).get(asked))
        # One the version of the connection does not have.
        with pytest.raises(kmipkit.InvalidRequest) as refused:
            client.batch().add_operation(Operation.DEACTIVATE)
        assert refused.value.nothing_was_sent and refused.value.is_not_in_version

    async def main() -> None:
        async with await AsyncPool.connect(options(servers), 1) as pool:
            assert versions(await pool.send_operation(Operation.DISCOVER_VERSIONS))

    asyncio.run(main())


def test_the_payload_of_every_answer_when_asked(servers: Servers) -> None:
    async def main() -> None:
        async with await AsyncPool.connect(options(servers), 1) as pool:
            batch = Batch(pool, keep_payloads=True)
            asked = batch.discover_versions()
            results = await pool.send_batch(batch)
        assert results.get(asked).protocol_versions
        assert results.payload(asked).child(Tag.PROTOCOL_VERSION) is not None

    asyncio.run(main())
