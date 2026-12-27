"""The same tasks over an asynchronous pool: what they give, that the event
loop goes on meanwhile, and that a task cancelled does not lose the new key."""

from __future__ import annotations

import asyncio
import contextvars
import sys
import threading
from collections.abc import AsyncIterator, Coroutine
from contextlib import asynccontextmanager
from typing import Any

import pytest
from kmipkit import AsyncPool, Client, Event, Item, KmipError, Verdict
from kmipkit.constants import EventKind, Operation, Tag

import kmipkit_agility as agility
from kmipkit_agility import AgilityError, Created, Guard, Rotated, SignWith

from .conftest import Server
from .test_agility import options
from .test_certificates import MONTH, named
from .test_migration import VALID, encrypted, gcm, old_key, policy
from .test_rotation import connected, make


@asynccontextmanager
async def pooled(server: Server, guard: Guard, port: int = 0) -> AsyncIterator[AsyncPool]:
    async with await AsyncPool.connect(
        options(server, port=port or server.port, request_hook=guard.hook), 2
    ) as pool:
        yield pool


async def beside(task: Coroutine[Any, Any, Any]) -> tuple[Any, int]:
    """What `task` gives, and how many turns the event loop had meanwhile."""
    turns = 0
    running = asyncio.ensure_future(task)
    while not running.done():
        await asyncio.sleep(0)
        turns += 1
    return running.result(), turns


def test_keys_over_a_pool(server: Server) -> None:
    async def tasks(guard: Guard, client: Client) -> None:
        async with pooled(server, guard) as pool:
            made = await guard.create_key_async(pool, "dek", "python-async")
            client.activate(made.unique_identifier)
            assert await guard.key_async(pool, "python-async") == made.unique_identifier
            assert await guard.rotate_if_due_async(pool, "dek", "python-async") is None

            rotated, turns = await beside(guard.rotate_async(pool, "dek", "python-async"))
            assert turns > 5, "the event loop was blocked"
            assert rotated.problems == []
            assert rotated.replaced.unique_identifier == made.unique_identifier
            assert guard.key(client, "python-async") == rotated.created.unique_identifier

            found, turns = await beside(guard.inventory_async(pool, page_size=1))
            assert turns > 5 and found == guard.inventory(client)
            assert await agility.inventory_async(pool) == agility.inventory(client)

            # The errors are those of the others, and two go at once.
            both = await asyncio.gather(
                guard.key_async(pool, "python-async"),
                guard.rotate_async(pool, "dek", "python-async-nobody"),
                return_exceptions=True,
            )
            assert both[0] == rotated.created.unique_identifier
            assert isinstance(both[1], AgilityError) and both[1].status == agility.NOT_FOUND
        with pytest.raises((KmipError, ValueError)):
            await guard.key_async(pool, "python-async")

    with connected(server) as (guard, client):
        asyncio.run(tasks(guard, client))


def test_migration_over_a_pool(server: Server) -> None:
    async def tasks(guard: Guard, client: Client) -> None:
        kept = encrypted(guard, client, "python-async-data")
        old = old_key(guard, client, "dek", "python-async-old")
        make(guard, client, "signing", "python-async-one")
        make(guard, client, "classic", "python-async-two")
        async with pooled(server, guard, server.pairs) as pool:
            migrated = await guard.migrate_async(pool, "dek", "python-async-old")
            assert migrated is not None and migrated.problems == []
            assert migrated.replaced.unique_identifier == old
            assert await guard.migrate_async(pool, "dek", "python-async-old") is None

            pair = await guard.create_key_async(pool, "signing", "python-async-pair")
            assert pair.public_key is not None

            # Several requests in one message.
            moved = await guard.reencrypt_async(
                pool, "dek", "python-async-data", kept, cryptographic_parameters=gcm()
            )
            assert moved is not None and moved.data != kept.data
            assert moved.unique_identifier == guard.key(client, "python-async-data")

            keys = (
                SignWith("signing", "python-async-one"),
                SignWith("classic", "python-async-two"),
            )
            signed = await guard.sign_dual_async(pool, keys, b"contract")
            assert await guard.verify_dual_async(pool, b"contract", signed) == (VALID, VALID)
            with pytest.raises(AgilityError) as failed:
                await guard.verify_dual_async(pool, b"another", signed)
            assert failed.value.status == agility.NOT_VERIFIED

    with connected(server, server.pairs) as (guard, client):
        policy(guard)
        asyncio.run(tasks(guard, client))


def test_certificates_over_a_pool(server: Server) -> None:
    async def tasks(client: Client, port: int) -> None:
        async with await AsyncPool.connect(options(server, port=port), 1) as pool:
            assert await agility.certificates_async(pool, MONTH) == agility.certificates(
                client, MONTH
            )
            old = named(client, "web").unique_identifier
            renewed = await agility.renew_certificate_async(pool, old)
            assert renewed.problems == [] and renewed.replaced.unique_identifier == old
            assert renewed.created == named(client, "web")

    port = server.certificates()
    with Client(options(server, port=port)) as client:
        asyncio.run(tasks(client, port))


def test_common_agility_cancelled_rotation_keeps_the_new_key(server: Server) -> None:
    async def tasks(guard: Guard, client: Client) -> None:
        loop, sent = asyncio.get_running_loop(), []
        cancelled_at = Operation.RE_KEY

        def hook(message: Item) -> Verdict:
            operation = message.find(Tag.OPERATION)
            assert operation is not None
            sent.append(operation.get_enumeration())
            if sent[-1] == cancelled_at:
                loop.call_soon_threadsafe(stop)
            return guard.decide(message)

        def stop() -> None:
            for task in asyncio.all_tasks(loop) if everyone else [running]:
                if task is not waiting:
                    task.cancel()

        waiting, everyone = asyncio.current_task(), False

        async with await AsyncPool.connect(options(server, request_hook=hook), 1) as pool:
            running: asyncio.Future[Any]
            running = asyncio.ensure_future(guard.rotate_async(pool, "dek", "python-cancelled"))
            with pytest.raises(asyncio.CancelledError) as cancelled:
                await running
            # Up to Python 3.10, who awaits the task gets another error, caused by that of the task.
            carrier = (
                cancelled.value if sys.version_info >= (3, 11) else cancelled.value.__context__
            )
            rotated: Rotated = carrier.rotated  # type: ignore[union-attr]
            assert sent[-1] == Operation.RE_KEY, "nothing is sent after it"
            assert rotated.created.unique_identifier == guard.key(client, "python-cancelled")

            # Before it, there is none to tell.
            cancelled_at = Operation.LOCATE
            running = asyncio.ensure_future(guard.rotate_async(pool, "dek", "python-cancelled"))
            with pytest.raises(asyncio.CancelledError) as cancelled:
                await running
            assert not hasattr(cancelled.value, "rotated") and sent[-1] == Operation.LOCATE

            # A key that is being made is not lost either.
            cancelled_at = Operation.CREATE
            running = asyncio.ensure_future(guard.create_key_async(pool, "dek", "python-new"))
            with pytest.raises(asyncio.CancelledError) as cancelled:
                await running
            carrier = (
                cancelled.value if sys.version_info >= (3, 11) else cancelled.value.__context__
            )
            created: Created = carrier.created  # type: ignore[union-attr]
            client.activate(created.unique_identifier)
            assert guard.key(client, "python-new") == created.unique_identifier

            # Nor when every task is cancelled, as the end of the event loop does.
            everyone = True
            running = asyncio.ensure_future(guard.rotate_async(pool, "dek", "python-new"))
            cancelled_at = Operation.RE_KEY
            with pytest.raises(asyncio.CancelledError) as cancelled:
                await running
            carrier = (
                cancelled.value if sys.version_info >= (3, 11) else cancelled.value.__context__
            )
            rotated = carrier.rotated  # type: ignore[union-attr]
            assert rotated.created.unique_identifier == guard.key(client, "python-new")

    with connected(server) as (guard, client):
        make(guard, client, "dek", "python-cancelled")
        asyncio.run(tasks(guard, client))


def test_a_cancelled_task_that_makes_nothing_does_not_wait(server: Server) -> None:
    async def tasks(guard: Guard) -> None:
        loop, go = asyncio.get_running_loop(), threading.Event()

        def hook(message: Item) -> Verdict:
            loop.call_soon_threadsafe(asked.set)
            assert go.wait(20)
            return guard.decide(message)

        async with await AsyncPool.connect(options(server, request_hook=hook), 1) as pool:
            for task in (
                guard.key_async(pool, "python-reads"),
                guard.inventory_async(pool),
                agility.inventory_async(pool),
                agility.certificates_async(pool, MONTH),
            ):
                asked = asyncio.Event()
                go.clear()
                running = asyncio.ensure_future(task)
                await asked.wait()
                running.cancel()
                # The hook goes on only once it has ended.
                loop.call_later(0.1, go.set)
                with pytest.raises(asyncio.CancelledError):
                    await running

    with connected(server) as (guard, client):
        make(guard, client, "dek", "python-reads")
        asyncio.run(tasks(guard))


@pytest.mark.skipif(sys.version_info < (3, 11), reason="asyncio.timeout is of Python 3.11")
def test_a_timeout_carries_the_new_key(server: Server) -> None:
    async def tasks(guard: Guard, client: Client) -> None:
        loop = asyncio.get_running_loop()

        def hook(message: Item) -> Verdict:
            operation = message.find(Tag.OPERATION)
            if operation is not None and operation.get_enumeration() == Operation.RE_KEY:
                loop.call_soon_threadsafe(limit.reschedule, loop.time())
            return guard.decide(message)

        async with await AsyncPool.connect(options(server, request_hook=hook), 1) as pool:
            with pytest.raises(TimeoutError) as late:
                async with asyncio.timeout(None) as limit:  # type: ignore[attr-defined]
                    await guard.rotate_async(pool, "dek", "python-late")
            rotated: Rotated = late.value.__cause__.rotated  # type: ignore[union-attr]
            assert rotated.created.unique_identifier == guard.key(client, "python-late")

    with connected(server) as (guard, client):
        make(guard, client, "dek", "python-late")
        asyncio.run(tasks(guard, client))


def test_every_request_of_a_task_is_of_where_it_was_started(server: Server) -> None:
    """Those after the first too: the span of each is under that of the program."""
    now: contextvars.ContextVar[str] = contextvars.ContextVar("now", default="none")
    calls: list[str] = []

    def trace(event: Event) -> None:
        if event.kind == EventKind.CALL:
            calls.append(now.get())

    async def tasks(guard: Guard, client: Client) -> None:
        make(guard, client, "dek", "python-async-traced")
        async with pooled(server, guard) as pool:
            pool.set_trace(trace)
            now.set("task")
            rotated = await guard.rotate_async(pool, "dek", "python-async-traced")
            assert rotated.problems == []

    with connected(server) as (guard, client):
        asyncio.run(tasks(guard, client))
    assert len(calls) > 1 and set(calls) == {"task"}
