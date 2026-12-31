"""Envelope encryption through the C library, against the server of the
test server that authenticates its Encrypt and Decrypt (it says it is Acme
KMS)."""

from __future__ import annotations

import io
import signal
import sys
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest

import kmipkit._library
from kmipkit import (
    Client,
    ConfigurationError,
    Envelope,
    Integrity,
    InvalidArgument,
    Options,
    Pool,
    RevocationReason,
    ServerError,
)
from kmipkit.constants import CryptographicUsageMask, RevocationReasonCode
from kmipkit.envelope import SealedInfo

from .conftest import Servers
from .test_docs import environment, run

CONTEXT = b"table=users;column=iban"
ACME = "acme|Acme KMS|1.0.0"
REPOSITORY = Path(__file__).resolve().parents[3]


def options(servers: Servers) -> Options:
    return Options(
        host="localhost",
        port=servers.identity_ports[ACME],
        ca_file=servers.ca,
        certificate_file=servers.certificate,
        key_file=servers.key,
    )


def kms_key(client: Client) -> str:
    key = client.create_aes_key(
        256, usage=CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    ).unique_identifier
    client.activate(key)
    return str(key)


def data(size: int) -> bytes:
    return bytes(i % 256 for i in range(size))


def test_every_size_opens_and_every_change_is_refused(servers: Servers) -> None:
    with Client(options(servers)) as client, Envelope(kms_key(client)) as envelope:
        envelope.segment_size(16)
        for size in (0, 1, 15, 16, 17, 33, 100):
            sealed = envelope.seal(client, data(size), CONTEXT)
            assert envelope.open(client, sealed, CONTEXT) == data(size)
            info = Envelope.info(sealed)
            assert (info.plaintext_size, info.segment_size, info.sealed_size) == (
                size,
                16,
                len(sealed),
            )
        changed = bytearray(envelope.seal(client, data(17), CONTEXT))
        for bit in range(len(changed) * 8):
            changed[bit // 8] ^= 1 << (bit % 8)
            with pytest.raises((Integrity, ConfigurationError)):
                envelope.open(client, changed, CONTEXT)
            changed[bit // 8] ^= 1 << (bit % 8)
        with pytest.raises(Integrity, match="it was changed, or the context or the key"):
            envelope.open(client, changed, b"elsewhere")


def test_another_key_is_accepted_only_when_said_and_rewrap_moves_the_data(
    servers: Servers,
) -> None:
    with Client(options(servers)) as client:
        old, rotated = kms_key(client), kms_key(client)
        with Envelope(old) as first:
            sealed = first.seal(client, data(40), CONTEXT)
        with (
            Envelope(rotated) as strict,
            Envelope(rotated).accept(old) as accepting,
            Envelope(rotated).accept_any_key() as anyone,
        ):
            with pytest.raises(ConfigurationError):
                strict.open(client, sealed, CONTEXT)
            assert accepting.open(client, sealed, CONTEXT) == data(40)
            assert anyone.open(client, sealed, CONTEXT) == data(40)
            rewrapped = accepting.rewrap(client, sealed, rotated)
            assert Envelope.info(rewrapped).key == rotated
            assert strict.open(client, rewrapped, CONTEXT) == data(40)


class Broken(io.RawIOBase):
    def writable(self) -> bool:
        return True

    def write(self, b: object) -> int:
        raise OSError("disk full")


class Greedy(io.RawIOBase):
    """A reader that gives more than it was asked for."""

    def read(self, size: int = -1) -> bytes:
        return b"x" * 4096


def test_a_reader_cannot_write_outside_the_buffer(servers: Servers) -> None:
    with Client(options(servers)) as client, Envelope(kms_key(client)) as envelope:
        with pytest.raises(ValueError, match="when asked for"):
            envelope.open_stream(client, Greedy(), io.BytesIO(), CONTEXT)
        # Text is not bytes: it was sealed as something else, without an error.
        with pytest.raises(TypeError, match="binary mode"):
            text: Any = io.StringIO("hello")  # what the types refuse, at run time
            envelope.seal_stream(client, text, io.BytesIO(), CONTEXT)
        for wrong in (-1, 2**64, True, 1.5):
            with pytest.raises(ValueError):
                envelope.reuse_data_key(wrong, 60)  # type: ignore[arg-type]
        with pytest.raises(ValueError):
            envelope.segment_size(2**32 + 16)


def test_common_envelope_stream_fails_with_another_call(servers: Servers) -> None:
    class Fails(io.BytesIO):
        def write(self, _: Any) -> int:
            raise failure

    with Client(options(servers)) as client:
        for keeps in (False, True):
            with Envelope(kms_key(client)) as envelope:
                if keeps:
                    envelope.reuse_data_key(100, 3600)
                    envelope.seal(client, b"first", CONTEXT)
                failure = InvalidArgument("of another call", nothing_was_sent=not keeps)
                with pytest.raises(ConfigurationError) as raised:
                    envelope.seal_stream(client, io.BytesIO(data(10)), Fails(), CONTEXT)
                assert raised.value.nothing_was_sent is keeps
                assert raised.value.__cause__ is failure
                assert failure.nothing_was_sent is not keeps


def test_streams_and_files(servers: Servers, tmp_path: Path) -> None:
    with Client(options(servers)) as client, Envelope(kms_key(client)) as envelope:
        envelope.segment_size(64)
        sealed, opened = io.BytesIO(), io.BytesIO()
        envelope.seal_stream(client, io.BytesIO(data(1000)), sealed, CONTEXT)
        envelope.open_stream(client, io.BytesIO(sealed.getvalue()), opened, CONTEXT)
        assert opened.getvalue() == data(1000)
        with pytest.raises(OSError, match="disk full"):
            envelope.open_stream(client, io.BytesIO(sealed.getvalue()), Broken(), CONTEXT)

        plain, file, target = tmp_path / "plain", tmp_path / "sealed", tmp_path / "opened"
        plain.write_bytes(data(1000))
        envelope.seal_file(client, plain, file, CONTEXT)
        envelope.open_file(client, file, target, CONTEXT)
        assert target.read_bytes() == data(1000)
        assert Envelope.info_file(file).plaintext_size == 1000
        target.write_text("before")
        with pytest.raises(Integrity):
            envelope.open_file(client, file, target, b"x")
        assert target.read_text() == "before"
        assert sorted(path.name for path in tmp_path.iterdir()) == ["opened", "plain", "sealed"]


class Short(io.RawIOBase):
    """Takes up to seven bytes each time, as a pipe that is nearly full."""

    def __init__(self, takes: int | None = 7) -> None:
        self.takes = takes
        self.taken = b""

    def write(self, data: Any, /) -> int | None:
        if self.takes is None:
            return None
        self.taken += bytes(data[: self.takes])
        return min(self.takes, len(data))


class Silent:
    """Takes everything and says nothing."""

    def __init__(self, says: object = None) -> None:
        self.says = says
        self.taken = b""

    def write(self, data: bytes, /) -> object:
        self.taken += data
        return self.says


def test_a_writer_that_takes_a_part_is_given_the_rest(servers: Servers) -> None:
    with Client(options(servers)) as client, Envelope(kms_key(client)) as envelope:
        envelope.segment_size(64)
        for sealed in (Short(), Silent(), Silent(True)):
            envelope.seal_stream(client, io.BytesIO(data(300)), sealed, CONTEXT)
            assert envelope.open(client, sealed.taken, CONTEXT) == data(300)
            opened = Short()
            envelope.open_stream(client, io.BytesIO(sealed.taken), opened, CONTEXT)
            assert opened.taken == data(300)
        with pytest.raises(OSError, match="took none"):
            envelope.seal_stream(client, io.BytesIO(data(300)), Short(0), CONTEXT)
        with pytest.raises(BlockingIOError):
            envelope.seal_stream(client, io.BytesIO(data(300)), Short(None), CONTEXT)


def test_the_data_keys_are_cleared_from_what_a_call_calls(servers: Servers) -> None:
    def key_part(sealed: bytes) -> bytes:
        return sealed[76 : Envelope.info(sealed).header_size]

    class Clears(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            envelope.clear_data_keys()
            return super().read(size)

    with Client(options(servers)) as client, Envelope(kms_key(client)) as envelope:
        envelope.reuse_data_key(100, 60)
        before = envelope.seal(client, b"value", CONTEXT)
        during = io.BytesIO()
        envelope.seal_stream(client, Clears(b"value"), during, CONTEXT)
        after = envelope.seal(client, b"value", CONTEXT)
        assert key_part(during.getvalue()) == key_part(before)
        assert key_part(after) != key_part(before)


def test_common_envelope_time_under_a_millisecond(servers: Servers) -> None:
    with Client(options(servers)) as client, Envelope(kms_key(client)) as envelope:
        envelope.reuse_data_key(200, 0.0009)
        keys: set[bytes] = set()
        start = time.monotonic()
        while (key := key_part(envelope.seal(client, b"", b""))) not in keys:
            assert time.monotonic() - start < 10, "no data key was used twice"
            keys.add(key)


def test_a_time_under_a_millisecond_is_not_zero(servers: Servers) -> None:
    calls: list[int] = []

    class Library:
        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

        def kmip_envelope_set_reuse_data_key(self, h: Any, n: int, ms: int, e: Any) -> int:
            calls.append(ms)
            return 0

        def kmip_envelope_set_cache_data_keys(self, h: Any, n: int, ms: int, e: Any) -> int:
            calls.append(ms)
            return 0

    real = kmipkit._library.lib()
    with Envelope("a key") as envelope, pytest.MonkeyPatch.context() as patch:
        patch.setattr(kmipkit._library, "lib", Library)
        for seconds in (0, 0.0005, 1.5, float("inf")):
            envelope.reuse_data_key(1, seconds).cache_data_keys(1, seconds)
        assert calls == [0, 0, 1, 1, 1500, 1500, 2**62, 2**62]
        with pytest.raises(ValueError, match="negative"):
            envelope.reuse_data_key(1, -0.0001)


def test_the_info_of_sealed_data_is_one_line() -> None:
    # Whoever wrote the data chose the key it names.
    info = SealedInfo("k\nkey: \u2028x", 1, 2, 3, 4)
    assert str(info).startswith("SealedInfo(key='k\\nkey: \\u2028x', segment_size=1, ")


def test_the_limits_and_the_key_are_public() -> None:
    with Envelope("a key") as envelope:
        assert envelope.key == "a key"
    assert (Envelope.SEGMENT_SIZE, Envelope.MIN_SEGMENT_SIZE) == (64 << 10, 16)
    assert Envelope.MAX_SEGMENT_SIZE == 16 << 20
    assert (Envelope.REUSE_BYTES, Envelope.MAX_REUSE_BYTES) == (1 << 30, 1 << 40)
    assert Envelope.MAX_REUSE_MESSAGES == 1 << 32


def test_what_a_call_calls_cannot_change_nor_close_its_envelope(servers: Servers) -> None:
    refused: list[str] = []

    def tries(*_: object) -> None:
        for change in (
            lambda: envelope.accept("another"),
            envelope.accept_any_key,
            lambda: envelope.segment_size(64),
            lambda: envelope.reuse_data_key(5, 60),
            lambda: envelope.reuse_data_key_bytes(5),
            lambda: envelope.cache_data_keys(5, 60),
            envelope.close,
        ):
            with pytest.raises(RuntimeError) as error:
                change()
            refused.append(str(error.value))

    class Tries(io.BytesIO):
        def read(self, size: int | None = -1) -> bytes:
            tries()
            return b""

    def seal() -> None:
        envelope.seal_stream(client, Tries(), io.BytesIO(), CONTEXT)
        client.set_trace(tries)
        envelope.seal(client, b"value", CONTEXT)
        client.set_trace(None)

    client = Client(options(servers))
    envelope = Envelope(kms_key(client))
    # On a thread that does not hold up the exit: without the refusal it waits for ever.
    sealing = threading.Thread(target=seal, daemon=True)
    sealing.start()
    sealing.join(30)
    assert not sealing.is_alive(), "it waits for itself"
    # The stream, and at least one event of the trace.
    assert len(refused) >= 14
    # Nothing was closed, and once the call ends the settings change again.
    envelope.segment_size(64)
    assert Envelope.info(envelope.seal(client, b"value", CONTEXT)).segment_size == 64
    envelope.close()
    client.close()


def test_files_move_to_the_new_key_and_a_stopped_run_goes_on(
    servers: Servers, tmp_path: Path
) -> None:
    with Client(options(servers)) as client:
        old, rotated = kms_key(client), kms_key(client)
        files = [tmp_path / f"file{n}" for n in range(3)]
        with Envelope(old) as first:
            for file in files:
                file.write_bytes(first.seal(client, data(40), CONTEXT))
        broken = tmp_path / "broken"
        broken.write_text("not sealed data")
        with Envelope(rotated) as envelope:
            envelope.accept(old)
            assert envelope.rewrap_files(client, files[:1]).rewrapped == 1
            # One given twice is done, and reported, once.
            report = envelope.rewrap_files(client, [files[0], broken, *files[1:], broken, files[0]])
            assert (report.rewrapped, report.already) == (2, 1)
            assert list(report.failed) == [str(broken)]
            assert isinstance(report.failed[str(broken)], Integrity)
            for file in files:
                assert Envelope.info_file(file).key == rotated
                assert envelope.open(client, file.read_bytes(), CONTEXT) == data(40)


def test_common_envelope_vectors() -> None:
    vectors = REPOSITORY / "docs" / "envelope" / "vectors"
    checked = 0
    for line in (vectors / "vectors.txt").read_text().splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split(" ")
        if fields[0] == "invalid":
            with pytest.raises(Integrity):
                Envelope.info((vectors / fields[1]).read_bytes())
        else:
            info = Envelope.info_file(vectors / fields[1])
            assert info.key == "vector-kms-key"
            assert info.segment_size == int(fields[2])
            assert info.plaintext_size == (0 if fields[6] == "-" else len(fields[6]) // 2)
        checked += 1
    assert checked >= 17


def test_a_suite_is_written_when_set_and_read_without_saying(servers: Servers) -> None:
    with Client(options(servers)) as client:
        key, other = kms_key(client), kms_key(client)
        with Envelope(key) as plain, Envelope(key) as second, Envelope(other) as of_other:
            second.suite(2).segment_size(16)
            assert plain.seal(client, data(40), CONTEXT)[5] == 1
            sealed = second.seal(client, data(40), CONTEXT)
            assert sealed[5] == 2
            info = Envelope.info(sealed)
            assert info.plaintext_size == 40
            assert info.sealed_size - info.header_size == 40 + 3 * 28
            assert plain.open(client, sealed, CONTEXT) == data(40)
            moved = plain.rewrap(client, sealed, other)
            assert moved[5] == 2
            assert of_other.open(client, moved, CONTEXT) == data(40)
            second.suite(3)
            with pytest.raises(ConfigurationError, match="it is 1 or 2"):
                second.seal(client, data(1), CONTEXT)


def test_the_vectors_of_suite_2_open_through_a_kms(servers: Servers) -> None:
    def from_hex(digits: str) -> bytes:
        return b"" if digits == "-" else bytes.fromhex(digits)

    vectors = REPOSITORY / "docs" / "envelope" / "vectors" / "suite-2"
    opened = refused = 0
    of_vectors = options(servers)
    of_vectors.port = servers.envelope()
    with Client(of_vectors) as client, Envelope("vector-kms-key") as envelope:
        for line in (vectors / "vectors.txt").read_text().splitlines():
            fields = line.split(" ")
            if fields[0] in ("#", "kms-key"):
                continue
            sealed = (vectors / fields[1]).read_bytes()
            if fields[0] == "valid":
                assert envelope.open(client, sealed, from_hex(fields[5])) == from_hex(fields[6])
                opened += 1
            else:
                with pytest.raises(Integrity):
                    envelope.open(client, sealed, from_hex(fields[2]))
                refused += 1
    assert (opened, refused) == (11, 19)


def test_threads_share_an_envelope_and_a_pool(servers: Servers) -> None:
    with Client(options(servers)) as client:
        key = kms_key(client)
    with Pool(options(servers), 3) as pool, Envelope(key) as envelope:
        envelope.reuse_data_key(5, 60).cache_data_keys(5, 60)

        def work(_: int) -> None:
            for i in range(10):
                with pool.acquire() as lent:
                    sealed = envelope.seal(lent, data(i), CONTEXT)
                    assert envelope.open(lent, sealed, CONTEXT) == data(i)

        with ThreadPoolExecutor(6) as threads:
            # list() raises here what a thread raised.
            list(threads.map(work, range(6)))


def key_part(sealed: bytes) -> bytes:
    """The same bytes in two sealed values when they share a data key."""
    return sealed[76 : Envelope.info(sealed).header_size]


def test_data_keys_are_kept_up_to_their_bytes_and_until_cleared(servers: Servers) -> None:
    with Client(options(servers)) as client:
        key = kms_key(client)
        with Envelope(key) as envelope:
            envelope.reuse_data_key(100, 3600).reuse_data_key_bytes(20).cache_data_keys(100, 3600)
            first, second, third = (envelope.seal(client, data(10), CONTEXT) for _ in range(3))
            assert key_part(first) == key_part(second) != key_part(third)
            envelope.open(client, first, CONTEXT)
            reason = RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION)
            client.retire(key, reason.to_item())
            # The window docs/envelope.md warns of: until it is cleared.
            assert envelope.open(client, second, CONTEXT) == data(10)
            envelope.clear_data_keys()
            with pytest.raises(ServerError):
                envelope.open(client, second, CONTEXT)


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no timer that sends a signal")
def test_a_time_limit_of_the_program_ends_a_stream(servers: Servers) -> None:
    class Limit(Exception):
        pass

    ends: list[float] = []

    def over(signum: int, frame: object) -> None:
        # Once in each turn: what is raised after it is of the test.
        if not ends:
            ends.append(time.monotonic())
            raise Limit

    before, hook = signal.signal(signal.SIGALRM, over), sys.unraisablehook
    try:
        with Client(options(servers)) as client, Envelope(kms_key(client)) as envelope:
            sealed = io.BytesIO()
            envelope.seal_stream(client, io.BytesIO(bytes(4 << 20)), sealed, CONTEXT)
            for turn in range(40):
                ends.clear()
                reader = io.BytesIO(sealed.getvalue())
                writer = io.BytesIO()
                # It comes while C runs, as a stream begins or in it.
                try:
                    signal.setitimer(signal.ITIMER_REAL, 0.002 + turn * 0.0002)
                    envelope.open_stream(client, reader, writer, CONTEXT)
                    signal.setitimer(signal.ITIMER_REAL, 0)
                except Limit:
                    assert ends
                else:
                    assert not ends, "the time limit was lost"
                    assert writer.getvalue() == bytes(4 << 20)
                finally:
                    signal.setitimer(signal.ITIMER_REAL, 0)
                assert sys.unraisablehook is hook
    finally:
        signal.signal(signal.SIGALRM, before)


def test_common_envelope_cleared_while_calls_run(servers: Servers) -> None:
    with Client(options(servers)) as client:
        key = kms_key(client)
    reading, cleared, done = threading.Event(), threading.Event(), threading.Event()
    in_time: list[bool] = []

    class Late(io.BytesIO):
        """Data that comes when the data keys are cleared, or after 10 seconds."""

        def read(self, size: int | None = -1) -> bytes:
            reading.set()
            in_time.append(cleared.wait(10))
            done.set()
            return super().read(size)

    with Envelope(key) as envelope, Pool(options(servers), 5) as pool:
        envelope.reuse_data_key(100, 3600)

        def seal_on() -> None:
            with pool.acquire() as lent:
                while not done.is_set():
                    envelope.seal(lent, data(10), CONTEXT)

        def seal_late() -> None:
            try:
                with pool.acquire() as lent:
                    envelope.seal_stream(lent, Late(data(10)), io.BytesIO(), CONTEXT)
            finally:
                done.set()

        with ThreadPoolExecutor(6) as threads:
            calls: list[Future[Any]] = [threads.submit(seal_on) for _ in range(4)]
            calls.append(threads.submit(seal_late))
            assert reading.wait(30)
            # It waits for the calls running.
            calls.append(threads.submit(envelope.segment_size, 1024))
            time.sleep(0.2)
            envelope.clear_data_keys()
            cleared.set()
            for call in calls:
                call.result()
    assert in_time[0], "clear_data_keys waited for the calls running or for the setting"


FORK = """
import os
from kmipkit import Client, Envelope, Options
from kmipkit.constants import CryptographicUsageMask as Usage

def connect():
    return Client(Options(host=os.environ["KMIP_HOST"], port=int(os.environ["KMIP_PORT"]),
        ca_file=os.environ["KMIP_CA"], certificate_file=os.environ["KMIP_CERT"],
        key_file=os.environ["KMIP_KEY"]))

client = connect()
key = client.create_aes_key(256, usage=Usage.ENCRYPT | Usage.DECRYPT).unique_identifier
client.activate(key)
envelope = Envelope(str(key)).reuse_data_key(100, 3600)

def key_part(client):
    sealed = envelope.seal(client, b"value", b"")
    return sealed[76 : Envelope.info(sealed).header_size]

before = key_part(client)
reader, writer = os.pipe()
if os.fork() == 0:
    os.write(writer, key_part(connect()))
    os._exit(0)
os.close(writer)
child = os.read(reader, 4096)
os.wait()
print(len(child) > 0, child == before, key_part(client) == before)
"""


@pytest.mark.skipif(sys.platform != "linux", reason="fork")
def test_a_forked_process_does_not_seal_with_the_data_key_of_its_parent(servers: Servers) -> None:
    env = environment(servers.ca.parent, servers.identity_ports[ACME])
    assert run(["-c", FORK], env) == "True False True\n"


def test_the_example_opens_what_it_sealed(servers: Servers) -> None:
    printed = run(
        ["examples/envelope.py"],
        environment(servers.ca.parent, servers.identity_ports[ACME]),
    )
    assert "under the KMS key created here" in printed
    assert "opened: ES91 2100 0418 4502 0005 1332" in printed
    assert "with suite 2: 29 bytes open too" in printed
    assert "with another context: INTEGRITY" in printed
    assert "rewrap_files: 2 rewrapped, 0 failed" in printed
    assert "again: 0 rewrapped, 2 already done" in printed
    assert "100 values sealed and opened with 2 calls to the KMS" in printed
