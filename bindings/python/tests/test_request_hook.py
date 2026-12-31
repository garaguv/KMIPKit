"""The request hook (`Options.request_hook`): a function that sees every
request message before it leaves, against the fake server of the Rust
tests."""

from __future__ import annotations

import asyncio
import contextlib
import gc
import signal
import socket
import sys
import threading
import time
import weakref

import pytest

import kmipkit
from kmipkit import (
    AsyncPool,
    Client,
    Fill,
    Item,
    Pool,
    Refuse,
    RevocationReason,
    Send,
    Verdict,
    operations,
)
from kmipkit.constants import (
    CryptographicAlgorithm,
    ItemType,
    KeyPurpose,
    ObjectType,
    Operation,
    RevocationReasonCode,
    Status,
    Tag,
)

from .conftest import Servers
from .test_server import options


def operations_of(message: Item) -> list[int]:
    """The operation of every batch item of a request message."""
    found = []
    for item in message.children(Tag.BATCH_ITEM):
        operation = item.child(Tag.OPERATION)
        assert operation is not None
        value = operation.get_enumeration()
        assert value is not None
        found.append(value)
    return found


def no_destroy(message: Item) -> Verdict:
    if Operation.DESTROY in operations_of(message):
        return Refuse("this program never destroys keys")
    return Send()


def with_group(item: Item, group: str) -> Item:
    """A copy of `item` with an Object Group added to every Attributes in it."""
    if item.type != ItemType.STRUCTURE:
        return item
    copy = Item.structure(item.tag, *(with_group(child, group) for child in item))
    if item.tag == Tag.ATTRIBUTES:
        copy.add(Item.text(Tag.OBJECT_GROUP, group))
    return copy


def grouped(message: Item) -> Verdict:
    return Fill(with_group(message, "by-policy"))


def test_the_hook_sees_each_request_without_credentials(servers: Servers) -> None:
    seen: list[Item] = []

    def watch(message: Item) -> Verdict:
        seen.append(message)
        return Send()

    given = options(servers, username="ana", password="secret", request_hook=watch)
    with Client(given) as client:
        key = client.create_aes_key(256, KeyPurpose.ENCRYPT).unique_identifier
        client.destroy(key)
    assert [operations_of(message) for message in seen] == [
        [Operation.CREATE],
        [Operation.DESTROY],
    ]
    for message in seen:
        header = message.child(Tag.REQUEST_HEADER)
        assert header is not None and header.find(Tag.CREDENTIAL) is None


def test_a_refused_request_raises_and_is_not_sent(servers: Servers) -> None:
    with Client(options(servers, request_hook=no_destroy)) as client:
        key = client.create_aes_key(128, KeyPurpose.ENCRYPT).unique_identifier
        with pytest.raises(kmipkit.Refused) as refused:
            client.destroy(key)
        error = refused.value
        assert error.kind == Status.REFUSED
        assert error.origin == kmipkit.Origin.LIBRARY
        assert error.nothing_was_sent
        assert "never destroys keys" in str(error)
        assert str(error).startswith("KMIPKit: ")
        # Not sent: the key is still there.
        client.get(unique_identifier=key)
        client.set_request_hook(None)
        client.destroy(key)


def test_a_filled_request_is_sent_and_previewed_with_what_was_added(servers: Servers) -> None:
    request = operations.CreateRequest(
        object_type=ObjectType.SYMMETRIC_KEY,
        attributes=kmipkit.Attributes()
        .add_enumeration(Tag.CRYPTOGRAPHIC_ALGORITHM, CryptographicAlgorithm.AES)
        .add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 256),
    )
    with Client(options(servers, request_hook=grouped)) as client:
        assert "by-policy" in client.preview_request(request)
        key = client.send(request).unique_identifier
        client.set_request_hook(None)
        assert "by-policy" not in client.preview_request(request)
        client.destroy(key)


def test_a_hook_that_changes_what_was_written_or_fails_refuses(servers: Servers) -> None:
    def changes(message: Item) -> Verdict:
        # The length the program asked for becomes another.
        def changed(item: Item) -> Item:
            if item.tag == Tag.CRYPTOGRAPHIC_LENGTH:
                return Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 128)
            if item.type != ItemType.STRUCTURE:
                return item
            return Item.structure(item.tag, *(changed(child) for child in item))

        return Fill(changed(message))

    def fails(message: Item) -> Verdict:
        raise RuntimeError("the policy is not loaded")

    def answers_nonsense(message: Item) -> Verdict:
        return "send"  # type: ignore[return-value]

    def says_nothing(message: Item) -> Verdict:
        return None  # type: ignore[return-value]

    with Client(options(servers)) as client:
        for hook, said in [
            (changes, "changes what the program wrote"),
            (fails, "the policy is not loaded"),
            (answers_nonsense, "not a Verdict"),
            (says_nothing, "NoneType, not a Verdict"),
        ]:
            client.set_request_hook(hook)
            with pytest.raises(kmipkit.Refused, match=said):
                client.create_aes_key(256, KeyPurpose.ENCRYPT)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no pthread_kill")
def test_a_hook_that_a_signal_ends_before_its_first_line_refuses(
    servers: Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Stop(BaseException):
        pass

    def stop(*_: object) -> None:
        raise Stop

    asked: list[list[int]] = []

    def hook(message: Item) -> Verdict:
        asked.append(operations_of(message))
        return Send()

    program = threading.get_ident()
    armed = threading.Event()

    def carry(source: socket.socket, target: socket.socket, answers: bool) -> None:
        with contextlib.suppress(OSError):  # the other end closed it first
            while data := source.recv(65536):
                if answers and armed.is_set():
                    # The program is in the library, which waits for this: the
                    # next Python it runs is the hook, for the next request.
                    armed.clear()
                    signal.pthread_kill(program, signal.SIGUSR1)
                    time.sleep(0.1)
                target.sendall(data)
            target.shutdown(socket.SHUT_WR)

    def between(listening: socket.socket) -> None:
        near, _ = listening.accept()
        with near, socket.create_connection(("localhost", servers.tls_port)) as far:
            back = threading.Thread(target=carry, args=(far, near, True))
            back.start()
            carry(near, far, False)
            back.join()

    reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION).to_item()
    lost: list[object] = []
    monkeypatch.setattr(sys, "unraisablehook", lambda said: lost.append(said.exc_type))
    before = signal.signal(signal.SIGUSR1, stop)
    try:
        with socket.create_server(("localhost", 0)) as listening:
            carrying = threading.Thread(target=between, args=(listening,))
            carrying.start()
            given = options(servers, request_hook=hook)
            given.port = listening.getsockname()[1]
            with Client(given) as client:
                key = str(client.create_aes_key(256, KeyPurpose.ENCRYPT).unique_identifier)
                client.activate(key)
                asked.clear()
                armed.set()
                with pytest.raises(kmipkit.Refused, match="ended without saying") as refused:
                    client.retire(key, reason)
                # The Get Attributes was, before it.
                assert not refused.value.nothing_was_sent
            carrying.join()
    finally:
        signal.signal(signal.SIGUSR1, before)
    assert (asked, lost) == ([[Operation.GET_ATTRIBUTES]], [Stop])
    with Client(options(servers)) as client:
        client.retire(key, reason)


def test_an_order_to_stop_in_the_hook_is_raised_by_the_call(servers: Servers) -> None:
    orders: list[BaseException] = [KeyboardInterrupt(), SystemExit(3)]

    def stops(message: Item) -> Verdict:
        del message
        raise orders[0]

    with Client(options(servers)) as client:
        while orders:
            client.set_request_hook(stops)
            with pytest.raises(type(orders[0])) as raised:
                client.create_aes_key(256, KeyPurpose.ENCRYPT)
            assert raised.value is orders.pop(0)
            assert isinstance(raised.value.__cause__, kmipkit.Refused)
        # Once: the next refusal is its own.
        client.set_request_hook(lambda message: Refuse("no more"))
        with pytest.raises(kmipkit.Refused, match="no more"):
            client.create_aes_key(256, KeyPurpose.ENCRYPT)


def test_a_hook_or_trace_replaced_is_not_kept(servers: Servers) -> None:
    class Listener:
        def hook(self, message: Item) -> Verdict:
            return Send()

        def trace(self, event: kmipkit.Event) -> None: ...

    with Client(options(servers)) as client:
        listener = Listener()
        kept = weakref.ref(listener)
        client.set_request_hook(listener.hook)
        client.set_trace(listener.trace)
        del listener
        client.destroy(client.create_aes_key(256, KeyPurpose.ENCRYPT).unique_identifier)
        assert kept() is not None
        client.set_request_hook(None)
        client.set_trace(None)
        gc.collect()
        assert kept() is None


def test_every_client_of_a_pool_asks_the_hook(servers: Servers) -> None:
    errors: list[BaseException] = []

    def work(pool: Pool) -> None:
        try:
            with pool.acquire() as client:
                key = client.create_aes_key(256, KeyPurpose.ENCRYPT).unique_identifier
                with pytest.raises(kmipkit.Refused):
                    client.destroy(key)
                # Until the client is given back to the pool.
                client.set_request_hook(None)
                client.destroy(key)
        except BaseException as error:  # noqa: BLE001
            errors.append(error)

    with Pool(options(servers, request_hook=no_destroy), 2) as pool:
        threads = [threading.Thread(target=work, args=(pool,)) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    assert errors == []


def test_the_asynchronous_pool_asks_it_too(servers: Servers) -> None:
    async def run() -> None:
        async with await AsyncPool.connect(options(servers, request_hook=no_destroy), 1) as pool:
            key = (await pool.create_aes_key(256, KeyPurpose.ENCRYPT)).unique_identifier
            with pytest.raises(kmipkit.Refused):
                await pool.destroy(key)
        with Client(options(servers)) as client:
            client.destroy(key)

    asyncio.run(run())


def test_a_hook_of_a_pool_cannot_close_it_and_does_not_keep_it(servers: Servers) -> None:
    async def run() -> weakref.ref[AsyncPool]:
        box: dict[str, AsyncPool] = {}

        def closing(message: Item) -> Verdict:
            del message
            # On the pool's own thread: it would wait for this very request.
            box["pool"].close()
            return Send()

        pool = await AsyncPool.connect(options(servers, request_hook=closing), 1)
        box["pool"] = pool
        with pytest.raises(kmipkit.Refused, match="own thread"):
            await pool.create_aes_key(256, KeyPurpose.ENCRYPT)
        await pool.aclose()
        return weakref.ref(pool)

    # Looked at once the loop has ended, which waits for its threads: the one that
    # ran `aclose` refers to the pool for a moment after the await.
    gone = asyncio.run(run())
    # The hook refers to its pool, which still goes.
    gc.collect()
    assert gone() is None
