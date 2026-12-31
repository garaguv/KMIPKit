"""What must never happen, whatever the program does: memory used after it
was freed, a callback that leaves the library with an undefined answer, a
number cut short, a secret printed or left unerased.

A scenario that would crash the interpreter runs in a new one
(`isolated`), so that a crash fails the test and not the whole run.
"""

from __future__ import annotations

import asyncio
import copy
import dataclasses
import gc
import os
import pickle
import subprocess
import sys
import textwrap
import threading
import time
import weakref
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.hashes import SHA256

import kmipkit
from kmipkit import (
    AsyncPool,
    Attributes,
    Batch,
    BlindIndex,
    Call,
    Client,
    Envelope,
    Handler,
    Id,
    Item,
    JwsKey,
    Naming,
    Options,
    Pool,
    Refusal,
    _convert,
    _library,
    aio,
    byok,
    jwk_set,
    operations,
    transfer,
)
from kmipkit._core import Request, Response
from kmipkit._life import Life
from kmipkit.constants import (
    Cloud,
    CryptographicAlgorithm,
    CryptographicUsageMask,
    Encoding,
    ObjectType,
    Operation,
    ResultReason,
    Tag,
    Version,
)
from kmipkit.cryptography import private_key

from .conftest import Servers
from .test_envelope import ACME, kms_key

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

# What every isolated program starts with: a request message of a server,
# and the options of the test servers from the command line.
PRELUDE = """
import sys, threading, time, gc
import kmipkit
from kmipkit import *
from kmipkit.constants import *

def message(operation, *payload):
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
            Item.enumeration(Tag.OPERATION, operation),
            Item.structure(Tag.REQUEST_PAYLOAD, *payload),
        ),
    ).encode()

def options(**changes):
    port, ca, certificate, key = sys.argv[1:5]
    return Options(host="localhost", port=int(port), ca_file=ca,
                   certificate_file=certificate, key_file=key, timeout_ms=10_000, **changes)
"""


def isolated(
    code: str, servers: Servers | None = None, timeout: float = 60
) -> subprocess.CompletedProcess[str]:
    """Runs `code` (after `PRELUDE`) in a new interpreter."""
    arguments = []
    if servers is not None:
        arguments = [
            str(servers.tls_port),
            str(servers.ca),
            str(servers.certificate),
            str(servers.key),
        ]
    program = PRELUDE + textwrap.dedent(code)
    return subprocess.run(
        [sys.executable, "-c", program, *arguments],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=dict(os.environ),
        check=False,
    )


def clean(result: subprocess.CompletedProcess[str]) -> str:
    """The output of an isolated program that must have ended well."""
    assert result.returncode == 0, f"exit {result.returncode}\n{result.stdout}\n{result.stderr}"
    return result.stdout


def options(servers: Servers, **changes: Any) -> Options:
    return Options(
        host="localhost",
        port=servers.tls_port,
        ca_file=servers.ca,
        certificate_file=servers.certificate,
        key_file=servers.key,
        timeout_ms=10_000,
        **changes,
    )


# ---------------------------------------------------------------------------
# 1. What is read from an item outlives what is done to the item
# ---------------------------------------------------------------------------


def test_a_child_outlives_its_parent_growing() -> None:
    output = clean(
        isolated("""
        s = Item.structure(Tag.CRYPTOGRAPHIC_PARAMETERS, Item.text(Tag.NAME_VALUE, "A" * 64))
        first, child, found = s[0], s.child(Tag.NAME_VALUE), s.find(Tag.NAME_VALUE)
        iterated = next(iter(s))
        for _ in range(2000):
            s.add(Item.text(Tag.NAME_VALUE, "B" * 64))
        junk = [Item.bytes(Tag.DATA, b"\\xff" * 200) for _ in range(2000)]
        print({x.get_text() for x in (first, child, found, iterated)})
        """)
    )
    assert output.strip() == "{'" + "A" * 64 + "'}"


def test_an_attribute_outlives_its_list_growing() -> None:
    output = clean(
        isolated("""
        a = Attributes().add_text(Tag.OBJECT_GROUP, "A" * 64)
        first, got, iterated = a[0], a.get(Tag.OBJECT_GROUP), next(iter(a))
        for _ in range(2000):
            a.add_text(Tag.OBJECT_GROUP, "B" * 64)
        junk = [Item.bytes(Tag.DATA, b"\\xff" * 200) for _ in range(2000)]
        print({x.get_text() for x in (first, got, iterated)})
        """)
    )
    assert output.strip() == "{'" + "A" * 64 + "'}"


# ---------------------------------------------------------------------------
# 2. The answer to Query lives until the library has read it
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("returned", ["new", "given"])
def test_the_answer_to_query_lives_until_it_is_read(returned: str) -> None:
    output = clean(
        isolated(f"""
        import dataclasses
        class H(Handler):
            def on_query(self, request, version, response):
                if "{returned}" == "given":
                    return response
                info = Item.structure(
                    Tag.SERVER_INFORMATION,
                    *[Item.text(Tag.SERVER_NAME, "N" * 100) for _ in range(50)],
                )
                return dataclasses.replace(
                    response, vendor_identification="me", server_information=info
                )
        query = message(
            Operation.QUERY,
            Item.enumeration(Tag.QUERY_FUNCTION, QueryFunction.QUERY_SERVER_INFORMATION),
        )
        for _ in range(20):
            reply, _ = kmipkit.respond(H(), query)
            gc.collect()
            junk = [Item.bytes(Tag.DATA, b"\\xff" * 200) for _ in range(500)]
        print(Item.decode(reply).find(Tag.SERVER_INFORMATION) is not None)
        """)
    )
    assert output.strip() == ("True" if returned == "new" else "False")


# ---------------------------------------------------------------------------
# 3. A function given to a lent client ends with the loan
# ---------------------------------------------------------------------------


def test_the_trace_of_a_borrower_ends_when_it_gives_the_client_back(
    servers: Servers,
) -> None:
    output = clean(
        isolated(
            """
            seen = {"pool": 0, "first": 0, "second": 0}
            def counter(name):
                def trace(event):
                    seen[name] += 1
                return trace
            pool = Pool(options(trace=counter("pool")), 1)
            for borrower in ("first", "second"):
                client = pool.acquire()
                client.set_trace(counter(borrower))
                client.discover_versions()
                client.close()
                del client
                gc.collect()
                junk = [kmipkit.client._trace_function(lambda e: None) for _ in range(50)]
                del junk
                gc.collect()
            before = dict(seen)
            third = pool.acquire()
            third.discover_versions()
            third.close()
            pool.close()
            print(before["first"] > 0, before["second"] > 0)
            print(seen["first"] == before["first"], seen["second"] == before["second"])
            print(seen["pool"] > before["pool"])
            """,
            servers,
        )
    )
    assert output.split() == ["True"] * 5


# ---------------------------------------------------------------------------
# 4. Closing waits for the calls in progress
# ---------------------------------------------------------------------------


def test_closing_a_pool_fails_every_get_that_waits(
    servers: Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    pool = Pool(options(servers), 1)
    lent = pool.acquire()
    failures: list[BaseException] = []

    def wait() -> None:
        try:
            pool.acquire()
        except ValueError as error:
            failures.append(error)

    threads = [threading.Thread(target=wait, daemon=True) for _ in range(3)]
    for thread in threads:
        thread.start()
    time.sleep(0.1)
    pool.close()
    for thread in threads:
        thread.join(10)
    assert len(failures) == 3
    assert lent.closed

    # Closed between having the connection and lending it.
    pool = Pool(options(servers), 1)
    closes = threading.Thread(target=pool.close, daemon=True)
    lend = Client._lent

    def late(*given: Any) -> Client:
        closes.start()
        while not pool._life.closed:
            time.sleep(0.001)
        time.sleep(0.05)
        return lend(*given)

    monkeypatch.setattr(Client, "_lent", late)
    with pytest.raises(ValueError, match="the pool was closed"):
        pool.acquire()
    closes.join(10)
    assert not closes.is_alive()


def test_closing_a_pool_waits_for_a_get_in_progress() -> None:
    output = clean(
        isolated("""
        import socket
        # A server that accepts and never speaks TLS: get() waits in the handshake.
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        accepted = []
        threading.Thread(
            target=lambda: [accepted.append(server.accept()[0]) for _ in range(5)], daemon=True
        ).start()
        pool = Pool(
            Options(host="127.0.0.1", port=server.getsockname()[1],
                    insecure_skip_verification=True, timeout_ms=1500, connect_timeout_ms=1500),
            2,
        )
        out = []
        def work():
            try:
                out.append(pool.acquire())
            except BaseException as error:
                out.append(error)
        workers = [threading.Thread(target=work) for _ in range(2)]
        for worker in workers:
            worker.start()
        time.sleep(0.5)
        pool.close()
        print("closed after the gets:", all(not w.is_alive() for w in workers))
        junk = [Attributes().add_text(0x420056, "x" * i) for i in range(1, 3000)]
        for worker in workers:
            worker.join(10)
        print([type(o).__name__ for o in out])
        try:
            pool.acquire()
        except ValueError as error:
            print("after:", error)
        """)
    )
    lines = output.splitlines()
    assert lines[0] == "closed after the gets: True"
    assert "Client" not in lines[1]
    assert lines[2] == "after: the pool is closed"


def test_closing_a_listener_interrupts_and_waits_for_an_accept_in_progress(
    servers: Servers,
) -> None:
    output = clean(
        isolated(
            """
            _, ca, certificate, key = sys.argv[1:5]
            listener = Listener(ListenerOptions(
                address="127.0.0.1:0", certificate_file=certificate, key_file=key, ca_file=ca,
                timeout_ms=2000))
            out = []
            def accept():
                try:
                    out.append(listener.accept())
                except BaseException as error:
                    out.append(error)
            accepting = threading.Thread(target=accept)
            accepting.start()
            time.sleep(0.3)
            # Closing interrupts the accept, and frees the listener only once
            # the call of the library has returned (the Life of the listener
            # waits for it): the thread is then done within moments.
            started = time.monotonic()
            listener.close()
            accepting.join(10)
            print("interrupted at once:", time.monotonic() - started < 1.0)
            print([type(o).__name__ for o in out])
            try:
                listener.accept()
            except kmipkit.ListenerClosed as error:
                print("after:", error.message)
            """,
            servers,
        )
    )
    lines = output.splitlines()
    assert lines[0] == "interrupted at once: True"
    assert lines[1] == "['ListenerClosed']"
    assert lines[2] == "after: KMIPKit: the listener was closed"


def test_what_is_closed_says_so(servers: Servers) -> None:
    listener = kmipkit.Listener(
        kmipkit.ListenerOptions(
            address="127.0.0.1:0",
            certificate_file=servers.certificate,
            key_file=servers.key,
            ca_file=servers.ca,
        )
    )
    options = kmipkit.Options(host="localhost")
    for held in (kmipkit.Pool(options, 1), kmipkit.Envelope("a-key"), listener):
        assert not held.closed
        held.close()
        assert held.closed
        held.close()
        assert held.closed


def test_a_life_waits_for_its_calls() -> None:
    freed: list[int] = []
    life = Life(7, freed.append, "thing")
    inside = threading.Event()
    leave = threading.Event()

    def call() -> None:
        with life.call():
            inside.set()
            leave.wait(10)

    worker = threading.Thread(target=call)
    worker.start()
    inside.wait(10)
    closer = threading.Thread(target=life.close)
    closer.start()
    time.sleep(0.2)
    assert freed == [] and closer.is_alive()
    with pytest.raises(ValueError, match=r"closed"), life.call():
        pass
    # The finalizer never frees what is in use.
    life.finalize()
    assert freed == []
    leave.set()
    worker.join(10)
    closer.join(10)
    assert freed == [7]
    assert not life.close()


def test_a_life_refuses_a_call_or_a_close_from_inside_a_call() -> None:
    freed: list[int] = []
    life = Life(7, freed.append, "connection", one_at_a_time=True)
    with life.call():
        with pytest.raises(RuntimeError, match="already in a call"), life.call():
            pass
        with pytest.raises(RuntimeError, match="cannot be closed"):
            life.close()
    assert freed == []
    assert life.close() and freed == [7]


def test_stopping_a_life_wakes_a_call_that_waits_for_its_turn() -> None:
    life = Life(7, lambda handle: None, "connection", one_at_a_time=True)
    inside = threading.Event()
    leave = threading.Event()
    refused: list[float] = []

    def first() -> None:
        with life.call():
            inside.set()
            leave.wait(10)

    def second() -> None:
        try:
            with life.call():
                pass
        except ValueError:
            refused.append(time.monotonic())

    holder = threading.Thread(target=first)
    holder.start()
    inside.wait(10)
    waiter = threading.Thread(target=second)
    waiter.start()
    time.sleep(0.2)
    life.stop()
    waiter.join(5)
    # Refused at once, not when the call before it ends.
    assert refused and not leave.is_set()
    leave.set()
    holder.join(10)


# ---------------------------------------------------------------------------
# 5. The exit of the interpreter with a thread in a call
# ---------------------------------------------------------------------------


def test_exit_with_a_daemon_thread_in_a_call(servers: Servers) -> None:
    output = clean(
        isolated(
            """
            import atexit
            atexit.register(lambda: (time.sleep(1.5), print("exiting cleanly")))
            def slow(event):
                time.sleep(0.5)
            client = Client(options(trace=slow))
            def work():
                while True:
                    client.discover_versions()
            threading.Thread(target=work, daemon=True).start()
            time.sleep(0.7)
            """,
            servers,
        )
    )
    assert "exiting cleanly" in output


# ---------------------------------------------------------------------------
# 6. A callback cannot use or close what is calling it
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("does", ["close", "query"])
def test_a_trace_cannot_reenter_its_client(servers: Servers, does: str) -> None:
    result = isolated(
        f"""
        box = {{}}
        def trace(event):
            try:
                if "{does}" == "close":
                    box["client"].close()
                else:
                    box["client"].query(query_functions=[1])
            except RuntimeError as error:
                box["refused"] = str(error)
        client = Client(options(trace=trace))
        box["client"] = client
        client.discover_versions()
        print("refused:", "refused" in box)
        print("still open:", not client.closed)
        client.close()
        """,
        servers,
    )
    assert clean(result).split() == ["refused:", "True", "still", "open:", "True"]


def test_a_trace_cannot_wait_for_a_connection_of_its_pool(servers: Servers) -> None:
    refused: list[type[Exception]] = []

    def trace(event: object) -> None:
        try:
            pool.acquire()
        except (RuntimeError, kmipkit.KmipError) as error:
            refused.append(type(error))

    with Pool(options(servers, trace=trace, pool_wait_ms=100), 1) as pool, pool.acquire() as client:
        refused.clear()  # the trace of connecting, while `get` is in the pool
        client.discover_versions()
    assert refused
    assert set(refused) == {RuntimeError}


# ---------------------------------------------------------------------------
# 7. A handler always gives the library a defined answer
# ---------------------------------------------------------------------------


def _notify_reply(handler: Handler) -> tuple[int | None, int | None, str | None]:
    """Status, reason and message of the answer to a Notify."""
    request = (
        Item.structure(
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
                Item.enumeration(Tag.OPERATION, Operation.NOTIFY),
                Item.structure(
                    Tag.REQUEST_PAYLOAD,
                    Item.text(Tag.UNIQUE_IDENTIFIER, "x"),
                    Item.structure(Tag.ATTRIBUTES),
                ),
            ),
        )
    ).encode()
    reply, _ = kmipkit.respond(handler, request)
    answer = Item.decode(reply)
    status, reason, message = (
        answer.find(Tag.RESULT_STATUS),
        answer.find(Tag.RESULT_REASON),
        answer.find(Tag.RESULT_MESSAGE),
    )
    return (
        None if status is None else status.get_enumeration(),
        None if reason is None else reason.get_enumeration(),
        None if message is None else message.get_text(),
    )


def _refusing(error: BaseException) -> Handler:
    class Refusing(Handler):
        def on_notify(self, request: operations.NotifyRequest) -> None:
            raise error

    return Refusing()


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        ("not allowed", "not allowed"),
        ("bad\0message", "bad message"),
        (b"no", "b'no'"),
        (ValueError("why"), "why"),
    ],
)
def test_a_refusal_is_always_answered(message: Any, expected: str) -> None:
    status, reason, text = _notify_reply(
        _refusing(Refusal(ResultReason.PERMISSION_DENIED, message))
    )
    assert status not in (None, 0)
    assert reason == ResultReason.PERMISSION_DENIED
    assert text == expected


def test_a_refusal_with_a_reason_that_is_not_one() -> None:
    status, reason, _ = _notify_reply(_refusing(Refusal(2**40, "too big")))
    assert status not in (None, 0)
    assert reason == ResultReason.GENERAL_FAILURE


def test_a_failing_handler_does_not_tell_the_server_why(
    caplog: pytest.LogCaptureFixture,
) -> None:
    status, reason, text = _notify_reply(_refusing(KeyError("the secret path /etc/keys")))
    assert status not in (None, 0)
    assert reason == ResultReason.GENERAL_FAILURE
    assert text == "the client failed to handle the request"
    assert "the secret path" in caplog.text
    assert "a handler failed; the request is refused" in caplog.text


# ---------------------------------------------------------------------------
# 8. Numbers, flags and bytes are checked before they cross
# ---------------------------------------------------------------------------


def test_numbers_out_of_range_are_refused() -> None:
    with pytest.raises(ValueError, match=r"Integer"):
        Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 2**32 + 5)
    with pytest.raises(ValueError, match=r"Interval"):
        Item.interval(Tag.LEASE_TIME, -1)
    with pytest.raises(ValueError, match=r"Enumeration"):
        Item.enumeration(Tag.OBJECT_TYPE, -1)
    with pytest.raises(ValueError, match=r"tag"):
        Item.integer(2**32, 1)
    with pytest.raises(ValueError, match=r"Integer"):
        Attributes().add_integer(Tag.CRYPTOGRAPHIC_LENGTH, 2**31)
    keep = _convert.Keep()
    with pytest.raises(ValueError, match=r"CreateRequest\.object_type"):
        _convert.request_to_c(
            operations.CreateRequest(object_type=2**32 + 2, attributes=Attributes()), keep
        )
    for name, value in (
        ("port", 70000),
        ("timeout_ms", 2**63 + 5),
        ("max_message_size", -1),
        ("pool_wait_ms", -(2**63) - 1),
    ):
        changes: dict[str, Any] = {name: value}
        with pytest.raises(ValueError, match=rf"Options\.{name}"):
            kmipkit.client.options_to_c(Options(host="h", **changes), keep)
    vendor = kmipkit.Vendor("x", (1, 70000, 0))
    with pytest.raises(ValueError, match=r"Vendor\.version"):
        kmipkit.client.options_to_c(Options(host="h", vendors=[vendor]), keep)


def test_the_numbers_of_the_functions_are_refused_out_of_range() -> None:
    """What C would take modulo 2**32, or a bool taken as 1: refused before
    it crosses, as the fields of the requests are."""
    item = Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 128)
    for call, match in (
        (lambda: kmipkit.tag_name(2**32 + int(Tag.UNIQUE_IDENTIFIER)), r"tag"),
        (lambda: kmipkit.tag_name(-1), r"tag"),
        (lambda: kmipkit.value_name(Tag.STATE, 2**32 + 2), r"value"),
        (lambda: kmipkit.value_name(2**32 + int(Tag.STATE), 2), r"tag"),
        (lambda: kmipkit.tag_in_version(Tag.NAME, 2**32 + 0x0201), r"version"),
        (lambda: kmipkit.status_name(2**32 + 3), r"status"),
        (lambda: kmipkit.vendor_value("cosmian", 2**32, "x"), r"tag"),
        (lambda: item.encode(2**32 + 1), r"encoding"),
        (lambda: Item.decode(b"", 2**32), r"encoding"),
        (lambda: item.key_bytes(2**32 + 0x0201), r"version"),
    ):
        with pytest.raises(ValueError, match=match):
            call()
    flag: Any = True
    for call, match in (
        (lambda: kmipkit.tag_name(flag), r"tag"),
        (lambda: kmipkit.value_name(Tag.STATE, flag), r"value"),
        (lambda: kmipkit.status_name(flag), r"status"),
        (lambda: item.encode(flag), r"encoding"),
        (lambda: Item.decode(b"", flag), r"encoding"),
        (lambda: kmipkit.tag_in_version(Tag.NAME, flag), r"version"),
    ):
        with pytest.raises(TypeError, match=match):
            call()


@pytest.mark.parametrize(
    ("changes", "error", "match"),
    [
        ({"error_continuation": 2**32 + 1}, ValueError, r"Batch\.error_continuation"),
        ({"error_continuation": -1}, ValueError, r"Batch\.error_continuation"),
        ({"asynchronous": 2**32 + 1}, ValueError, r"Batch\.asynchronous"),
        ({"asynchronous": True}, TypeError, r"Batch\.asynchronous"),
        ({"error_continuation": True}, TypeError, r"Batch\.error_continuation"),
    ],
)
def test_the_numbers_of_a_batch_are_refused_out_of_range(
    changes: dict[str, Any], error: type[Exception], match: str
) -> None:
    with Client.over(_Nowhere(), Version.V2_1) as client:
        batch = Batch(client, **changes)
        batch.add(operations.QueryRequest())
        with pytest.raises(error, match=match):
            client.send_batch(batch)


def test_the_flags_of_a_naming_are_flags() -> None:
    item = Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, 128)
    with pytest.raises(TypeError, match=r"Naming\.vendor_names"):
        item.encode(Encoding.JSON, Naming(vendor_names=1))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"Naming\.hexadecimal_enumerations"):
        item.encode(Encoding.JSON, Naming(hexadecimal_enumerations="yes"))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"Naming\.vendors"):
        item.encode(Encoding.JSON, Naming(vendors="cosmian"))


def test_flags_and_bytes_are_of_their_type() -> None:
    keep = _convert.Keep()
    not_bytes: Any = 16
    with pytest.raises(TypeError, match=r"Boolean"):
        Item.boolean(Tag.SENSITIVE, "no")  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"EncryptRequest\.data"):
        _convert.request_to_c(
            operations.EncryptRequest(unique_identifier="k", data=not_bytes), keep
        )
    with pytest.raises(TypeError, match=r"Byte String"):
        Item.bytes(Tag.DATA, not_bytes)
    with pytest.raises(TypeError, match=r"Options\.https"):
        kmipkit.client.options_to_c(Options(host="h", https=1), keep)  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"Options\.port"):
        kmipkit.client.options_to_c(Options(host="h", port="5696"), keep)  # type: ignore[arg-type]
    # Bytes given in any of the three forms are the same bytes.
    for given in (b"\x01\x02", bytearray(b"\x01\x02"), memoryview(b"\x01\x02")):
        assert Item.bytes(Tag.DATA, given).get_bytes() == b"\x01\x02"
    assert Item.bytes(Tag.DATA, memoryview(b"")).get_bytes() == b""


# ---------------------------------------------------------------------------
# 9. The asynchronous pool on its own thread
# ---------------------------------------------------------------------------


def test_the_async_pool_cannot_be_closed_on_its_own_thread(
    servers: Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    pool = AsyncPool(options(servers), 1)
    real = _convert.payload_from_c

    def closing(cls: Any, c: Any) -> Any:
        pool.close()
        return real(cls, c)

    async def main() -> None:
        monkeypatch.setattr(_convert, "payload_from_c", closing)
        with pytest.raises(RuntimeError, match=r"own thread"):
            await pool.discover_versions()
        monkeypatch.setattr(_convert, "payload_from_c", real)
        assert (await pool.discover_versions()).protocol_versions

    asyncio.run(main())
    pool.close()


def test_an_async_pool_collected_on_a_pool_thread(servers: Servers) -> None:
    output = clean(
        isolated(
            """
            import asyncio
            from kmipkit import _convert
            doomed = [AsyncPool(options(), 1)]
            pool = AsyncPool(options(), 1)
            real = _convert.payload_from_c
            def collecting(cls, c):
                # The last reference to another pool goes on the pool's thread.
                doomed.clear()
                gc.collect()
                return real(cls, c)
            _convert.payload_from_c = collecting
            async def main():
                return await pool.discover_versions()
            print(bool(asyncio.run(main()).protocol_versions))
            _convert.payload_from_c = real
            pool.close()
            print("done")
            """,
            servers,
            timeout=60,
        )
    )
    assert output.split() == ["True", "done"]


def test_an_async_pool_lives_while_its_cancelled_requests_run(
    servers: Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    freed: list[str] = []
    real = aio._free_holding

    def spy(handle: int, trace: Any) -> None:
        real(handle, trace)
        freed.append(threading.current_thread().name)

    monkeypatch.setattr(aio, "_free_holding", spy)

    traced, go_on = threading.Event(), threading.Event()

    def slow(event: kmipkit.Event) -> None:
        # Keeps the requests in C while the test drops the pool.
        traced.set()
        go_on.wait(30)

    async def main() -> weakref.ref[AsyncPool]:
        pool = AsyncPool(options(servers), 1)
        pool.set_trace(slow)
        tasks = [asyncio.ensure_future(pool.discover_versions()) for _ in range(3)]
        while not traced.is_set():
            await asyncio.sleep(0.001)
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        gone = weakref.ref(pool)
        del pool, tasks
        gc.collect()
        # Nobody refers to the pool but its requests in flight.
        assert gone() is not None
        go_on.set()
        return gone

    gone = asyncio.run(main())
    deadline = time.monotonic() + 30
    while not freed and time.monotonic() < deadline:
        time.sleep(0.05)
    # Freed when the last answer came, never on the event loop's thread.
    assert freed == ["kmipkit-free"]
    assert gone() is None
    assert not aio._pending


def test_an_async_pool_collected_on_its_own_thread(servers: Servers) -> None:
    output = clean(
        isolated(
            """
            import asyncio, weakref
            from kmipkit import _convert, aio
            real_free = aio._free_holding
            freeing = threading.Event()
            def spy(handle, trace):
                freeing.set()
                real_free(handle, trace)
                # Late on purpose: the exit must wait for the free. The
                # collector runs on the pool's thread, which Python did not
                # start, and a thread started from there was a daemon the
                # exit did not wait for (seen on Windows: no line here).
                time.sleep(0.5)
                print("freed on", threading.current_thread().name,
                      threading.current_thread().daemon, flush=True)
            aio._free_holding = spy
            dropped = threading.Event()
            # What reads the answer, or that it was cancelled.
            for module, name in ((_convert, "payload_from_c"), (aio, "error_from")):
                def collecting(*given, real=getattr(module, name)):
                    # On the pool's thread, after the request let go of its pool
                    # and the program too: nothing collects it later.
                    dropped.wait(20)
                    gc.collect()
                    return real(*given)
                setattr(module, name, collecting)
            async def main():
                pool = AsyncPool(options(trace=lambda event: time.sleep(0.05)), 1)
                pool.__dict__["cycle"] = pool
                task = asyncio.ensure_future(pool.discover_versions())
                await asyncio.sleep(0)
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                gone = weakref.ref(pool)
                del pool, task
                dropped.set()
                return gone
            gone = asyncio.run(main())
            # Both are waited for, as their order depends on the version of
            # Python: with 3.10 `gone()` is None a moment before the thread
            # that frees is started (a program that ends in between leaves
            # the pool to the end of the process), with 3.15 after it.
            freeing.wait(30)
            for _ in range(600):
                if gone() is None:
                    break
                time.sleep(0.05)
            print("collected:", gone() is None)
            """,
            servers,
            timeout=60,
        )
    )
    freed = ["freed", "on", "kmipkit-free", "False"]
    assert output.split() in (["collected:", "True", *freed], [*freed, "collected:", "True"])


@pytest.mark.parametrize("does", ["drop", "close"])
def test_a_trace_that_drops_or_closes_its_async_pool(servers: Servers, does: str) -> None:
    output = clean(
        isolated(
            f"""
            import asyncio, weakref
            from kmipkit import aio
            real_free = aio._free_holding
            freed = threading.Event()
            def spy(handle, trace):
                real_free(handle, trace)
                print("freed on", threading.current_thread().name, flush=True)
                freed.set()
            aio._free_holding = spy
            box = []
            armed = []
            traced = threading.Event()
            def trace(event):
                traced.set()
                time.sleep(0.05)
                if not (armed and box):
                    return
                armed.clear()
                if "{does}" == "drop":
                    # The last reference the program had, on the pool's thread.
                    box.clear()
                    return
                try:
                    box[0].close()
                except RuntimeError as error:
                    print("refused:", "own thread" in str(error), flush=True)
            async def main():
                pool = AsyncPool(options(trace=trace), 1)
                box.append(pool)
                gone = weakref.ref(pool)
                armed.append(True)
                traced.clear()
                task = asyncio.ensure_future(pool.discover_versions())
                while not traced.is_set():
                    await asyncio.sleep(0.001)
                task.cancel()
                await asyncio.gather(task, return_exceptions=True)
                del pool, task
                return gone
            gone = asyncio.run(main())
            if "{does}" == "drop":
                for _ in range(600):
                    if gone() is None:
                        break
                    time.sleep(0.05)
                print("collected:", gone() is None)
                # The pool is freed on kmipkit-free after it is collected:
                # wait for it, not for the end of the process.
                freed.wait(30)
            else:
                for _ in range(600):
                    if not armed:
                        break
                    time.sleep(0.05)
                box[0].close()
                print("closed")
            """,
            servers,
            timeout=60,
        )
    )
    if does == "drop":
        assert "collected: True" in output
        assert "freed on kmipkit-free" in output
    else:
        assert output.split() == ["refused:", "True", "closed"]


def test_cancelling_a_task_that_awaits_an_answer(servers: Servers) -> None:
    async def main() -> None:
        async with AsyncPool(options(servers), 1) as pool:
            task = asyncio.ensure_future(pool.discover_versions())
            await asyncio.sleep(0)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
            # The pool goes on, with another connection if it was sent.
            assert (await pool.discover_versions()).protocol_versions
        assert not aio._pending

    asyncio.run(main())


def test_sending_without_a_running_loop(servers: Servers) -> None:
    pool = AsyncPool(options(servers), 1)
    try:
        coroutine = pool.discover_versions()
        with pytest.raises(RuntimeError):
            coroutine.send(None)
        coroutine.close()
        assert not aio._pending
        # A thread of its own with its own loop is fine.
        found: list[object] = []
        thread = threading.Thread(
            target=lambda: found.append(asyncio.run(pool.discover_versions()))
        )
        thread.start()
        thread.join(30)
        assert len(found) == 1
    finally:
        pool.close()


# ---------------------------------------------------------------------------
# 10. Secrets are erased even when a request cannot be converted
# ---------------------------------------------------------------------------


def test_secrets_are_erased_when_a_later_field_is_wrong(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    wiped: list[bool] = []

    class Spy(_convert.Keep):
        def wipe(self) -> None:
            wiped.append(bool(self.secrets))
            super().wipe()

    monkeypatch.setattr(_convert, "Keep", Spy)
    client = Client.over(_Nowhere(), Version.V2_1)
    try:
        request = operations.EncryptRequest(
            unique_identifier="k",
            data=bytearray(b"a secret"),
            iv_counter_nonce=5,  # type: ignore[arg-type]
        )
        with pytest.raises(TypeError, match=r"iv_counter_nonce"):
            client.send(request)
        assert wiped == [True]
        with pytest.raises(TypeError, match=r"iv_counter_nonce"):
            client.batch().add(request)
        assert wiped == [True, True]
    finally:
        client.close()


class _Nowhere:
    def exchange(self, request: bytes) -> bytes:
        raise AssertionError("nothing is to be sent")


# ---------------------------------------------------------------------------
# 11. A transport's failure keeps its reason
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("error", "expected"),
    [(OSError("bad\0reason"), "bad reason"), (OSError(), "OSError")],
)
def test_a_transport_failure_keeps_its_reason(error: BaseException, expected: str) -> None:
    class Failing:
        def exchange(self, request: bytes) -> bytes:
            raise error

    with Client.over(Failing(), Version.V2_1) as client, pytest.raises(kmipkit.KmipError) as failed:
        client.discover_versions()
    assert expected in failed.value.message


def test_a_transport_that_answers_something_else() -> None:
    class Wrong:
        def exchange(self, request: bytes) -> bytes:
            return 16  # type: ignore[return-value]

    with Client.over(Wrong(), Version.V2_1) as client, pytest.raises(kmipkit.KmipError) as failed:
        client.discover_versions()
    assert "Transport.exchange" in failed.value.message


# ---------------------------------------------------------------------------
# 12. Only the library's words are given Python names
# ---------------------------------------------------------------------------


def test_what_the_server_wrote_is_not_renamed(servers: Servers) -> None:
    # The fake server puts the identifier asked for in its message.
    with (
        Client(
            Options(
                host="localhost",
                port=servers.tls_port,
                ca_file=servers.ca,
                certificate_file=servers.certificate,
                key_file=servers.key,
            )
        ) as client,
        pytest.raises(kmipkit.ServerError) as refused,
    ):
        client.get("`kmip_locate`")
    assert refused.value.message == (
        'KMIP server: Get refused (Item Not Found): "no object `kmip_locate`"'
    )
    assert "`Client.locate`" in (refused.value.hint or "")
    text = "kmip: request\nRequestMessage\n  Name: kmip_locate\nkmip: hint: `kmip_locate`"
    assert kmipkit.client._event_text(text) == (
        "kmip: request\nRequestMessage\n  Name: kmip_locate\nkmip: hint: `Client.locate`"
    )


# ---------------------------------------------------------------------------
# 13. A client whose functions refer to it is collected
# ---------------------------------------------------------------------------


def test_a_client_its_transport_refers_to_is_collected() -> None:
    class Loop:
        client: Client | None = None

        def exchange(self, request: bytes) -> bytes:
            raise OSError("no")

    transport = Loop()
    client = Client.over(transport, Version.V2_1)
    transport.client = client
    gone = weakref.ref(client)
    del client, transport
    gc.collect()
    assert gone() is None


def test_a_pool_its_trace_refers_to_is_collected(servers: Servers) -> None:
    class Box:
        pool: Pool | None = None

    def make() -> weakref.ref[Pool]:
        box = Box()
        pool = Pool(options(servers, trace=lambda event: box.pool), 1)
        box.pool = pool
        return weakref.ref(pool)

    gone = make()
    gc.collect()
    assert gone() is None


def test_an_async_pool_its_trace_refers_to_is_collected(servers: Servers) -> None:
    class Box:
        pool: AsyncPool | None = None

    def make() -> weakref.ref[AsyncPool]:
        box = Box()
        pool = AsyncPool(options(servers, trace=lambda event: box.pool), 1)
        box.pool = pool
        return weakref.ref(pool)

    gone = make()
    gc.collect()
    assert gone() is None


# ---------------------------------------------------------------------------
# The other reviews: texts, secrets, handlers
# ---------------------------------------------------------------------------


def test_a_text_with_a_zero_byte_is_refused_by_name() -> None:
    keep = _convert.Keep()
    for name in ("host", "password", "server_name", "ca_file"):
        changes: dict[str, Any] = {"host": "h", "username": "u"}
        changes[name] = "a\0b"
        with pytest.raises(ValueError, match=rf"Options.{name}"):
            kmipkit.client.options_to_c(Options(**changes), keep)
    with pytest.raises(ValueError, match=r"GetRequest\.unique_identifier"):
        _convert.request_to_c(operations.GetRequest(unique_identifier="a\0b"), keep)
    with pytest.raises(ValueError, match=r"GetRequest\.unique_identifier"):
        _convert.request_to_c(operations.GetRequest(unique_identifier=Id.name("a\0b")), keep)
    with pytest.raises(ValueError, match=r"Name"):
        Attributes().add_name("a\0b")


MARKER = "MARKER-7f3a"


def test_a_text_that_is_not_unicode_is_refused_by_name_without_showing_it() -> None:
    wrong = f"{MARKER}\udcff"

    def options_with(name: str) -> None:
        changes: dict[str, Any] = {"host": "h", "username": "u", name: wrong}
        kmipkit.client.options_to_c(Options(**changes), _convert.Keep())

    def get(value: str) -> None:
        _convert.request_to_c(operations.GetRequest(unique_identifier=value), _convert.Keep())

    secrets = ("password", "key_passphrase", "pkcs12_password")
    calls: list[tuple[str, Callable[[], object]]] = [
        *((f"Options.{name}", partial(options_with, name)) for name in secrets),
        ("GetRequest.unique_identifier", lambda: get(wrong)),
        ("Text String", lambda: Item.text(Tag.PASSWORD, wrong)),
        ("a text of KMIP", lambda: Item.text(Tag.PASSWORD, f"{wrong}\0")),
    ]
    for name, call in calls:
        with pytest.raises(UnicodeEncodeError, match=f"{name} is not valid Unicode text") as raised:
            call()
        error = raised.value
        assert str(pickle.loads(pickle.dumps(error))) == str(error)
        assert MARKER not in f"{error!r} {vars(error)}"
        assert error.__cause__ is None and error.__context__ is None


def _secret_value(annotation: str) -> Any:
    if "tuple" in annotation:
        return (MARKER.encode(),)
    return MARKER.encode()


def test_no_secret_field_is_printed() -> None:
    secret_kinds = {"secret", "optional_secret", "secrets", "optional_data"}
    checked = 0
    for name in dir(operations):
        cls = getattr(operations, name)
        if not (
            isinstance(cls, type)
            and issubclass(cls, (Request, Response))
            and "_FIELDS" in cls.__dict__
        ):
            continue
        values: dict[str, Any] = {}
        for field in dataclasses.fields(cls):
            if field.name in dict(cls._FIELDS) and dict(cls._FIELDS)[field.name] in secret_kinds:
                values[field.name] = _secret_value(str(field.type))
            elif issubclass(cls, Response) and field.default is dataclasses.MISSING:
                values[field.name] = None
        if not any(dict(cls._FIELDS).get(f) in secret_kinds for f in values):
            continue
        instance = cls(**values)
        assert MARKER not in repr(instance), name
        assert MARKER not in str(instance), name
        checked += 1
    assert checked > 10
    # The raw messages of a response and of a batch, and the options.
    response = operations.GetResponse(
        object_type=ObjectType.SYMMETRIC_KEY,
        unique_identifier="k",
        object=Item.structure(Tag.SYMMETRIC_KEY),
        raw_ttlv=MARKER.encode(),
    )
    assert MARKER not in repr(response)
    results = kmipkit.BatchResults((), raw_ttlv=MARKER.encode(), raw_json=MARKER.encode())
    assert MARKER not in repr(results)
    secret_options = Options(
        host="h",
        password=MARKER,
        key_pem=MARKER.encode(),
        pkcs12=MARKER.encode(),
        pkcs12_password=MARKER,
    )
    assert MARKER not in repr(secret_options)
    in_the_query = Options(host="h", https_path=f"/kmip?token={MARKER}&b=?")
    assert repr(in_the_query) == repr(Options(host="h", https_path="/kmip"))
    assert MARKER not in repr(Call(extensions=[Item.bytes(Tag.DATA, MARKER.encode())]))


def test_passwords_in_an_item_are_not_printed() -> None:
    credential = Item.structure(
        Tag.CREDENTIAL,
        Item.structure(
            Tag.CREDENTIAL_VALUE,
            Item.text(Tag.USERNAME, "user"),
            Item.text(Tag.PASSWORD, MARKER),
            Item.text(Tag.ONE_TIME_PASSWORD, MARKER),
        ),
    )
    for text in (repr(credential), str(credential), credential.describe()):
        assert MARKER not in text
    assert "user" in credential.describe()


# ---------------------------------------------------------------------------
# Batches
# ---------------------------------------------------------------------------


def test_an_empty_batch(servers: Servers) -> None:
    with Client(options(servers)) as client:
        batch = client.batch()
        with pytest.raises(kmipkit.InvalidRequest) as refused:
            client.send_batch(batch)
        assert refused.value.nothing_was_sent
        # It stays as it was.
        receipt = batch.discover_versions()
        assert client.send_batch(batch).get(receipt).protocol_versions


def test_a_batch_refuses_what_it_cannot_send_and_keeps_the_rest(servers: Servers) -> None:
    with Client(options(servers, version=Version.V2_1)) as client:
        batch = client.batch()
        receipt = batch.discover_versions()
        with pytest.raises(ValueError, match=r"GetRequest\.unique_identifier"):
            batch.add(operations.GetRequest(unique_identifier="a\0b"))
        with pytest.raises(kmipkit.InvalidRequest) as refused:
            batch.deactivate(unique_identifier="key-1")  # Of KMIP 3.0.
        assert refused.value.is_not_in_version and len(batch) == 1
        assert client.send_batch(batch).get(receipt).protocol_versions


# ---------------------------------------------------------------------------
# 14. Who owns a handle, and frees it once
# ---------------------------------------------------------------------------


class _Interrupted:
    """The library, where Ctrl+C comes as `function` returns."""

    def __init__(self, function: str) -> None:
        self.function = function
        self.real = kmipkit._library.lib()
        self.freed: list[str] = []

    def __getattr__(self, name: str) -> Any:
        real = getattr(self.real, name)

        def interrupted(*arguments: Any) -> Any:
            real(*arguments)
            raise KeyboardInterrupt

        def freeing(*arguments: Any) -> Any:
            self.freed.append(name)
            return real(*arguments)

        if name == self.function:
            return interrupted
        return freeing if name.endswith("_free") else real


def test_a_life_is_freed_once_by_two_that_close_it() -> None:
    freed: list[int] = []
    again: list[bool] = []

    def free(handle: int) -> None:
        time.sleep(0.05)
        freed.append(handle)
        # As the `close` of a transport that closes its client.
        again.append(life.close())

    life = Life(7, free, "thing")
    results: list[tuple[bool, list[int]]] = []

    def close() -> None:
        results.append((life.close(), list(freed)))

    closers = [threading.Thread(target=close, daemon=True) for _ in range(2)]
    with life.call():
        for closer in closers:
            closer.start()
        time.sleep(0.1)
    for closer in closers:
        closer.join(10)
    # Both return once it is freed, and one of them freed it.
    assert sorted(results) == [(False, [7]), (True, [7])]
    assert (freed, again) == ([7], [False])


def test_what_holds_a_handle_cannot_be_copied(servers: Servers) -> None:
    stop = kmipkit.probe.ProbeStop()
    with Pool(options(servers), 1) as pool, pool.acquire() as client:
        for each in (stop, pool, client):
            for way in (copy.copy, copy.deepcopy, pickle.dumps):
                with pytest.raises(TypeError, match="cannot be copied nor pickled"):
                    way(each)
    with pytest.raises(TypeError, match=r"Listener\.accept"):
        kmipkit.serve.Connection()
    with pytest.raises(TypeError, match="ProbeStop"):
        kmipkit.probe.command([], stop=Item.integer(Tag.BATCH_COUNT, 1))  # type: ignore[arg-type]


def test_the_operation_of_a_request_does_not_change() -> None:
    request = operations.ActivateRequest(unique_identifier="k")
    with pytest.raises(AttributeError, match="OPERATION"):
        request.OPERATION = Operation.GET  # type: ignore[misc]


def test_an_item_is_read_while_another_thread_adds_to_it() -> None:
    output = clean(
        isolated(
            """
            item = Item.structure(Tag.ATTRIBUTES)
            attributes = Attributes()
            def add():
                for n in range(20000):
                    item.add(Item.integer(Tag.CRYPTOGRAPHIC_LENGTH, n))
                    attributes.add_integer(Tag.CRYPTOGRAPHIC_LENGTH, n)
            adding = threading.Thread(target=add)
            adding.start()
            while adding.is_alive():
                for each in (item, attributes):
                    if len(each):
                        each[-1]
                        each[0]
            adding.join()
            print(len(item), len(attributes))
            """,
            timeout=60,
        )
    )
    assert output.split() == ["20000", "20000"]


def test_an_item_is_not_freed_at_the_exit() -> None:
    """A daemon thread or an exit handler may still use it."""
    for each in (Item.integer(Tag.BATCH_COUNT, 1), Attributes()):
        finalizer: Any = each._finalizer
        assert not finalizer.atexit


@pytest.mark.parametrize("function", ["kmip_connect", "kmip_pool_acquire", "kmip_send_raw"])
def test_an_interruption_does_not_lose_what_c_gave(
    servers: Servers, monkeypatch: pytest.MonkeyPatch, function: str
) -> None:
    library = _Interrupted(function)
    with Pool(options(servers), 2) as pool, pool.acquire() as client:
        monkeypatch.setattr(kmipkit.client, "_lib", lambda: library)
        with pytest.raises(KeyboardInterrupt):
            if function == "kmip_connect":
                Client(options(servers))
            elif function == "kmip_pool_acquire":
                pool.acquire()
            else:
                client.send_raw(operations.DiscoverVersionsRequest())
        monkeypatch.undo()
    item = function == "kmip_send_raw"
    assert library.freed == ["kmip_item_free" if item else "kmip_client_free"]


def test_an_interruption_does_not_lose_what_1_3_0_gives(
    servers: Servers, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    given = options(servers)
    given.port = servers.signing()[0]
    wraps = options(servers)
    wraps.port = servers.wraps("well")
    sealing = options(servers)
    sealing.port = servers.identity_ports[ACME]
    from_port, to_port = servers.transfer("import")
    source, target = options(servers), options(servers)
    source.port, target.port = from_port, to_port
    public = (servers.ca.parent / "wrapping-key.pem").read_bytes()
    with (
        Pool(given, 1) as pool,
        Client(given) as signs,
        Client(wraps) as cloud,
        Client(sealing) as seals,
        Client(source) as old,
        Client(target) as new,
        Envelope(kms_key(seals)) as envelope,
    ):
        made = signs.create_key_pair(
            CryptographicAlgorithm.EC,
            256,
            usage=(CryptographicUsageMask.SIGN, CryptographicUsageMask.VERIFY),
        )
        ids = str(made.private_key_unique_identifier), str(made.public_key_unique_identifier)
        signs.activate(ids[0])
        token, key = JwsKey(signs, ids[1]), private_key(pool, *ids)
        assert isinstance(key, ec.EllipticCurvePrivateKey)
        wrapped = str(cloud.create_aes_key(256).unique_identifier)
        index = BlindIndex(
            envelope, seals, BlindIndex.new_key_for_any_column(envelope, seals), b"t.c"
        )
        buffer, text = "kmip_buffer_free", "kmip_string_free"
        journal = tmp_path / "old.journal"
        calls: list[tuple[str, str, Any]] = [
            (
                "kmip_blind_index_new_key_for_any_column",
                buffer,
                lambda: BlindIndex.new_key_for_any_column(envelope, seals),
            ),
            ("kmip_blind_index_fingerprint", text, lambda: index.fingerprint("a value")),
            ("kmip_jws_key_sign", buffer, lambda: token.sign(signs, ids[0], b"a.b")),
            ("kmip_jws_jwk_set", text, lambda: jwk_set([token])),
            ("kmip_signing_key_sign", buffer, lambda: key.sign(b"m", ec.ECDSA(SHA256()))),
            ("kmip_byok_wrap", buffer, lambda: byok.wrap(cloud, wrapped, Cloud.AWS, public)),
            (
                "kmip_transfer",
                "kmip_transfer_report_free",
                lambda: transfer.run(old, new, "old", journal, everything=True, dry_run=True),
            ),
        ]
        for function, freed, call in calls:
            library = _Interrupted(function)
            with monkeypatch.context() as patched, pytest.raises(KeyboardInterrupt):
                patched.setattr(kmipkit._library, "lib", lambda library=library: library)
                call()
            assert freed in library.freed, function


def test_an_interrupted_change_keeps_the_function_c_has(
    servers: Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    told: list[str] = []

    def trace(name: str) -> Any:
        return lambda event: told.append(name)

    with Client(options(servers, trace=trace("first"))) as client:
        told.clear()
        monkeypatch.setattr(kmipkit.client, "_lib", lambda: _Interrupted("kmip_client_set_trace"))
        with pytest.raises(KeyboardInterrupt):
            client.set_trace(trace("second"))
        monkeypatch.undo()
        gc.collect()
        client.discover_versions()
        assert set(told) == {"second"}
        assert len(client._traces) == 2
        client.set_trace(None)
        assert len(client._traces) == 1


def test_a_closed_client_or_pool_keeps_no_function(servers: Servers) -> None:
    class Kept:
        def trace(self, event: kmipkit.Event) -> None: ...

    for make in (Client, lambda given: Pool(given, 1), lambda given: AsyncPool(given, 1)):
        kept = Kept()
        gone = weakref.ref(kept)
        made = make(options(servers, trace=kept.trace))
        del kept
        assert gone() is not None
        made.close()
        gc.collect()
        assert gone() is None, type(made).__name__


def test_a_pool_is_not_closed_by_a_function_of_its_clients(servers: Servers) -> None:
    refused: list[str] = []

    def closes(event: kmipkit.Event) -> None:
        try:
            pool.close()
        except RuntimeError as error:
            refused.append(str(error))

    with Pool(options(servers), 1) as pool:
        with pool.acquire() as client:
            client.set_trace(closes)
            client.discover_versions()
            client.set_trace(None)
        assert refused and "one of its clients" in refused[0]
        # It is still open.
        with pool.acquire() as client:
            client.discover_versions()


def test_a_pool_waits_for_a_client_that_is_being_closed(servers: Servers) -> None:
    """Also when the one that closes it was interrupted."""
    pool = Pool(options(servers), 1)
    client = pool.acquire()
    client._life.stop()
    closing = threading.Thread(target=pool.close, daemon=True)
    closing.start()
    closing.join(10)
    assert not closing.is_alive() and client._life.freed


def test_an_interrupted_submission_keeps_its_functions(
    servers: Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def main() -> None:
        async with AsyncPool(options(servers), 1) as pool:
            with monkeypatch.context() as patched, pytest.raises(KeyboardInterrupt):
                patched.setattr(aio, "_lib", lambda: _Interrupted("kmip_async_send_with"))
                # Not awaited in a task: asyncio would end with it.
                pool.send(operations.DiscoverVersionsRequest()).send(None)
            assert (await pool.discover_versions()).protocol_versions
            # Its entry goes when it is answered, and not before.
            assert answered == [True]

    answered: list[bool] = []

    class Watched(dict):  # type: ignore[type-arg]
        def pop(self, *key: Any) -> Any:
            found = super().pop(*key)
            if found is not None and not answered:
                answered.append(threading.current_thread() is not threading.main_thread())
            return found

    monkeypatch.setattr(aio, "_pending", Watched(aio._pending))
    asyncio.run(main())


# ---------------------------------------------------------------------------
# 15. Batches, handlers and the pool's own thread
# ---------------------------------------------------------------------------


def test_what_is_not_a_client_is_refused(servers: Servers, tmp_path: Path) -> None:
    """C would read the handle of another object as that of a client."""

    class Mine(Client):
        pass

    given = options(servers)
    with Client(given) as client, Mine(given) as mine, Pool(given, 1) as pool:
        key = object.__new__(JwsKey)
        journal = tmp_path / "journal"
        for other in (pool, Item.integer(Tag.STATE, 1), None):
            uses: tuple[Callable[[Any], object], ...] = (
                lambda it: JwsKey(it, "id"),
                lambda it: key.sign(it, "id", b"a.b"),
                lambda it: byok.wrap(it, "id", Cloud.AWS, b"pem"),
                lambda it: transfer.run(it, client, "old", journal),
                lambda it: transfer.run(client, it, "old", journal),
            )
            for use in uses:
                with pytest.raises(TypeError, match=r"expected a Client, not (Pool|Item|NoneType)"):
                    use(other)
            with pytest.raises(TypeError, match="expected a JwsKey"):
                kmipkit.jwk_set([other])  # type: ignore[list-item]
        # A class of the program made from it is a client.
        with pytest.raises(kmipkit.KmipError):
            JwsKey(mine, "no such key")


def test_a_receipt_is_of_its_batch(servers: Servers) -> None:
    request = operations.DiscoverVersionsRequest()
    with Client(options(servers)) as client:
        one, other = client.batch(), client.batch()
        mine, theirs = one.add(request), other.add(request)
        assert isinstance(one.requests, tuple) and one.ephemeral_requests == set()
        results = client.send_batch(one)
        # One copy of the message, however many answers it holds.
        assert results.get(mine).raw_ttlv is results.raw_ttlv is not None
        for wrong in (results.get, results.error, one.ephemeral):
            with pytest.raises(ValueError, match="not of a request of this batch"):
                wrong(theirs)
            with pytest.raises(TypeError, match="expected a Receipt, not Batch"):
                wrong(one)  # type: ignore[arg-type]
        # A setting that is not one is refused also when it is empty.
        other.exchange_timeout_ms = ""  # type: ignore[assignment]
        with pytest.raises((TypeError, ValueError)):
            client.send_batch(other)


def test_a_batch_is_sent_once(servers: Servers) -> None:
    with Client(options(servers)) as client, Client(options(servers)) as stranger:
        batch = client.batch()
        receipt = batch.discover_versions()
        batch.asynchronous = 1 << 32
        with pytest.raises(ValueError):
            client.send_batch(batch)
        batch.asynchronous = 0
        with pytest.raises(kmipkit.InvalidArgument, match="another client"):
            stranger.send_batch(batch)
        # Nothing was sent: it still can be.
        assert client.send_batch(batch).get(receipt).protocol_versions
        spent: tuple[Callable[[], object], ...] = (
            lambda: client.send_batch(batch),
            batch.discover_versions,
            lambda: batch.ephemeral(receipt),
        )
        for again in spent:
            with pytest.raises(kmipkit.InvalidRequest, match="sent once") as refused:
                again()
            assert refused.value.nothing_was_sent
        with pytest.raises(TypeError, match="cannot be copied"):
            copy.copy(batch)

    async def main() -> None:
        async with await AsyncPool.connect(options(servers), 1) as pool:
            batch = pool.batch()
            with pytest.raises(kmipkit.InvalidRequest):
                await pool.send_batch(batch)
            receipt = batch.discover_versions()
            assert (await pool.send_batch(batch)).get(receipt).protocol_versions
            with pytest.raises(kmipkit.InvalidRequest, match="sent once"):
                await pool.send_batch(batch)

    asyncio.run(main())


def test_a_handler_is_not_a_coroutine() -> None:
    class Later(Handler):
        async def on_put(self, put: Any) -> None:  # type: ignore[override]
            raise AssertionError

    with pytest.raises(TypeError, match="on_put"):
        kmipkit.respond(Later(), b"")

    async def later() -> None:
        raise AssertionError

    class Hidden(Handler):
        def on_notify(self, notify: Any) -> None:
            return later()  # type: ignore[return-value]

    _status, reason, _message = _notify_reply(Hidden())
    assert reason == ResultReason.GENERAL_FAILURE


def test_the_async_pool_is_not_closed_by_what_its_own_thread_runs(
    servers: Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`aclose` too, nor by what reports that the trace failed."""
    refused: list[str] = []

    def refuse(close: Any) -> None:
        try:
            close()
        except RuntimeError as error:
            refused.append(str(error))

    def trace(event: kmipkit.Event) -> None:
        refuse(lambda: pool.aclose().send(None))
        raise LookupError("the trace failed")

    failed: list[Any] = []

    def hook(unraisable: Any) -> None:
        failed.append(unraisable.exc_type)
        refuse(pool.close)

    monkeypatch.setattr(sys, "unraisablehook", hook)

    async def main() -> None:
        assert (await pool.discover_versions()).protocol_versions

    pool = AsyncPool(options(servers), 1)
    pool.set_trace(trace)
    asyncio.run(main())
    pool.close()
    assert set(failed) == {LookupError}
    assert len(refused) == 2 * len(failed) and all("own thread" in text for text in refused)


def test_an_order_to_stop_in_the_hook_of_an_async_pool_refuses(servers: Servers) -> None:
    def stops(message: Item) -> kmipkit.Verdict:
        raise KeyboardInterrupt

    async def main() -> None:
        async with AsyncPool(options(servers, request_hook=stops), 1) as pool:
            with pytest.raises(kmipkit.Refused):
                await pool.create_aes_key(256)

    asyncio.run(main())


@pytest.mark.parametrize(
    ("path", "added"),
    [("kmipkit_c.dll", []), (os.path.join(".", "kmipkit_c.dll"), [os.getcwd()])],
)
def test_a_bare_name_is_not_looked_for_in_the_working_directory_on_windows(
    monkeypatch: pytest.MonkeyPatch, path: str, added: list[str]
) -> None:
    """And the directory of a path is in the search of DLLs while it is
    loaded only, not for every other DLL of the process after it."""
    searched: list[str] = []
    events: list[str] = []

    class Added:
        def __init__(self, directory: str) -> None:
            searched.append(directory)
            events.append("added")

        def __enter__(self) -> Added:
            return self

        def __exit__(self, *raised: object) -> None:
            events.append("removed")

    def load(name: str) -> str:
        events.append("loaded")
        if name.startswith("."):
            raise OSError("not a library")
        return name

    monkeypatch.setattr("sys.platform", "win32")
    monkeypatch.setattr("os.add_dll_directory", Added, raising=False)
    monkeypatch.setattr("ctypes.CDLL", load)
    if added:
        with pytest.raises(OSError, match="not a library"):
            _library.open_library(path)
        assert events == ["added", "loaded", "removed"]
    else:
        _library.open_library(path)
        assert events == ["loaded"]
    assert searched == added
