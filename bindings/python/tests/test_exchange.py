"""One exchange: how long it may take (`exchange_timeout_ms`), what an
asynchronous pool checks while its connections are busy, and a transport of
the caller's that fails. Against the TLS server of the test program, behind
a relay that can hold its answers back or let them through a byte at a
time."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
import socket
import threading
import time
from collections.abc import Iterator

import pytest

from kmipkit import (
    AsyncPool,
    Client,
    ConnectionFailure,
    KmipError,
    Options,
    Pool,
    PoolTimeout,
    Retry,
    TimeoutFailure,
    operations,
)
from kmipkit.constants import Encoding, Version

from .conftest import Servers
from .test_envelope import options

PASS, HOLD, TRICKLE = "pass", "hold", "trickle"


class Relay:
    """A TCP relay to a port of loopback. What the server answers is passed
    on as it comes (`PASS`), held back (`HOLD`) or passed a byte at a time,
    `delay` seconds apart (`TRICKLE`); what the client sends always goes.
    With `of_client`, the other way round."""

    def __init__(self, port: int, delay: float = 0.005, *, of_client: bool = False) -> None:
        self.of_client = of_client
        self.upstream = port
        self.delay = delay
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port: int = self.listener.getsockname()[1]
        self.changed = threading.Condition()
        self._mode = PASS
        #: Set when an answer is being held back.
        self.held = threading.Event()
        self.sockets: list[socket.socket] = [self.listener]
        threading.Thread(target=self._accept, daemon=True).start()

    @property
    def mode(self) -> str:
        return self._mode

    @mode.setter
    def mode(self, mode: str) -> None:
        with self.changed:
            self._mode = mode
            self.changed.notify_all()

    def _accept(self) -> None:
        while True:
            try:
                accepted, _ = self.listener.accept()
                server = socket.create_connection(("127.0.0.1", self.upstream))
            except OSError:
                return
            self.sockets += [accepted, server]
            threading.Thread(
                target=self._pump, args=(accepted, server, self.of_client), daemon=True
            ).start()
            threading.Thread(
                target=self._pump, args=(server, accepted, not self.of_client), daemon=True
            ).start()

    def _pump(self, source: socket.socket, target: socket.socket, slowed: bool) -> None:
        try:
            while data := source.recv(65536):
                trickle = False
                if slowed:
                    with self.changed:
                        while self._mode == HOLD:
                            self.held.set()
                            self.changed.wait()
                        trickle = self._mode == TRICKLE
                if not trickle:
                    target.sendall(data)
                    continue
                for index in range(len(data)):
                    target.sendall(data[index : index + 1])
                    time.sleep(self.delay)
        except OSError:
            pass
        finally:
            for end in (source, target):
                with contextlib.suppress(OSError):
                    end.shutdown(socket.SHUT_RDWR)

    def close(self) -> None:
        self.mode = PASS
        for end in self.sockets:
            with contextlib.suppress(OSError):
                end.shutdown(socket.SHUT_RDWR)
            end.close()


@pytest.fixture
def relay(servers: Servers) -> Iterator[Relay]:
    relay = Relay(servers.tls_port)
    try:
        yield relay
    finally:
        relay.close()


def through(servers: Servers, relay: Relay, **changes: object) -> Options:
    base = Options(
        host="localhost",
        port=relay.port,
        ca_file=servers.ca,
        certificate_file=servers.certificate,
        key_file=servers.key,
        timeout_ms=10_000,
        version=Version.V2_1,
        # Nothing is sent twice: one exchange, one failure.
        retry=Retry(),
    )
    return dataclasses.replace(base, **changes)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# exchange_timeout_ms
# ---------------------------------------------------------------------------


def test_an_exchange_that_takes_too_long_times_out(servers: Servers, relay: Relay) -> None:
    # Each read gets a byte in time (`timeout_ms` is 2 s); the whole answer
    # does not arrive in 0.3 s.
    with Client(through(servers, relay, timeout_ms=2_000, exchange_timeout_ms=300)) as client:
        client.discover_versions()  # in time while nothing is slowed down
        relay.mode = TRICKLE
        start = time.monotonic()
        with pytest.raises(TimeoutFailure):
            client.discover_versions()
        assert time.monotonic() - start < 1.5


@pytest.mark.parametrize("bound", [None, -1, 60_000])
def test_an_exchange_within_its_bound_or_without_one(
    servers: Servers, relay: Relay, bound: int | None
) -> None:
    # The same slow answer, which takes longer than the 0.3 s above: a
    # negative number bounds nothing, and the default and a generous bound are not reached.
    with Client(through(servers, relay, timeout_ms=2_000, exchange_timeout_ms=bound)) as client:
        client.discover_versions()
        relay.mode = TRICKLE
        start = time.monotonic()
        assert client.discover_versions().protocol_versions
        assert time.monotonic() - start > 0.3


def test_an_exchange_timeout_that_is_not_a_number_is_refused(servers: Servers) -> None:
    options = Options(host="localhost", port=servers.tls_port)
    with pytest.raises(TypeError, match=r"Options\.exchange_timeout_ms"):
        Client(dataclasses.replace(options, exchange_timeout_ms=1.5))  # type: ignore[arg-type]
    with pytest.raises(ValueError, match=r"Options\.exchange_timeout_ms"):
        Client(dataclasses.replace(options, exchange_timeout_ms=2**63))


# ---------------------------------------------------------------------------
# An asynchronous pool checks and shows a request without a connection
# ---------------------------------------------------------------------------


def test_validate_and_preview_while_every_connection_is_busy(
    servers: Servers, relay: Relay
) -> None:
    async def run() -> None:
        options = through(servers, relay, pool_wait_ms=100)
        async with await AsyncPool.connect(options, 1) as pool:
            relay.mode = HOLD
            busy = asyncio.ensure_future(pool.discover_versions())
            assert await asyncio.to_thread(relay.held.wait, 10)
            # Bytes the server sends after the handshake (a TLS session
            # ticket) can be what is held first: wait for the request too.
            deadline = time.monotonic() + 10
            while pool.in_flight != 1 and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            assert pool.in_flight == 1
            # The only connection is taken: these neither wait for it
            # (`PoolTimeout` after 100 ms) nor send anything.
            request = operations.GetRequest(unique_identifier="a-key")
            await pool.validate_request(request)
            assert "a-key" in await pool.preview_request(request)
            relay.mode = PASS
            assert (await busy).protocol_versions

    asyncio.run(run())


# ---------------------------------------------------------------------------
# A transport of the caller's is closed after a failed exchange
# ---------------------------------------------------------------------------


class FailsOnce:
    """A transport whose first exchange fails."""

    def __init__(self) -> None:
        self.exchanges = 0
        self.closed = 0

    def exchange(self, request: bytes) -> bytes:
        self.exchanges += 1
        raise ConnectionResetError("the tunnel is down")

    def close(self) -> None:
        self.closed += 1


def test_a_transport_is_closed_after_a_failed_exchange() -> None:
    transport = FailsOnce()
    with Client.over(transport, Version.V2_1) as client:
        with pytest.raises(ConnectionFailure, match="the tunnel is down"):
            client.discover_versions()
        # Closed then, not when the client is.
        assert transport.closed == 1
        # The client cannot open it again: nothing more is sent.
        with pytest.raises(ConnectionFailure):
            client.discover_versions()
        assert transport.exchanges == 1
    assert transport.closed == 1


@pytest.mark.parametrize(
    ("changes", "said"),
    [
        ({"port": 0}, r"Options\.port"),
        ({"timeout_ms": 0}, r"Options\.timeout_ms"),
        ({"connect_timeout_ms": 0}, r"Options\.connect_timeout_ms"),
        ({"exchange_timeout_ms": 0}, r"Options\.exchange_timeout_ms"),
        ({"version": 0}, r"Options\.version"),
        ({"retry": Retry(attempts=1, backoff=0)}, "backoff"),
        ({"retry": Retry(delay_ms=100)}, "without attempts"),
    ],
)
def test_a_zero_that_means_nothing_is_refused(
    servers: Servers, changes: dict[str, object], said: str
) -> None:
    with pytest.raises(ValueError, match=said):
        Client(dataclasses.replace(options(servers), **changes))  # type: ignore[arg-type]


def test_one_version_in_the_list_is_asked_for(servers: Servers) -> None:
    with Client(dataclasses.replace(options(servers), versions=[Version.V2_1])) as client:
        assert client.version == Version.V2_1
    assert client.version == Version.V2_1  # closed
    # The echo server refuses Discover Versions.
    echo = dataclasses.replace(options(servers), port=servers.echo_port, encoding=Encoding.JSON)
    with pytest.raises(KmipError):
        Client(dataclasses.replace(echo, versions=[Version.V2_1]))
    Client(dataclasses.replace(echo, versions=[Version.V2_0], version=Version.V2_1)).close()


def test_a_pool_that_does_not_wait(servers: Servers) -> None:
    with Pool(dataclasses.replace(options(servers), pool_wait_ms=0), 1) as pool, pool.acquire():
        before = time.monotonic()
        with pytest.raises(PoolTimeout, match="after 0"):
            pool.acquire()
        assert time.monotonic() - before < 5
