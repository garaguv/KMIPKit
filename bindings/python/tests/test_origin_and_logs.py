"""Where an error comes from (the two classes, the prefixes of the messages,
the detail), and the library's logs: off by default, turned on from code and
from the environment, and never with a secret in them."""

from __future__ import annotations

import base64
import logging
import os
import pickle
import re
import subprocess
import sys
import threading
from collections.abc import Iterator
from pathlib import Path

import pytest

import kmipkit
from kmipkit import (
    Client,
    KmipError,
    KmipLibraryError,
    KmipServerError,
    Options,
    Origin,
    Pool,
    RevocationReason,
    _library,
    _logs,
    errors,
)
from kmipkit.constants import CryptographicUsageMask, ResultReason, RevocationReasonCode, Status

from .conftest import Servers

PASSWORD = "a-password-that-must-not-leak"
PLAINTEXT = b"PLAINTEXT-THAT-MUST-NOT-LEAK"


def options(servers: Servers, **changes: object) -> Options:
    given: dict[str, object] = {
        "host": "localhost",
        "port": servers.tls_port,
        "ca_file": str(servers.ca),
        "certificate_file": str(servers.certificate),
        "key_file": str(servers.key),
        "timeout_ms": 10_000,
    }
    return Options(**{**given, **changes})  # type: ignore[arg-type]


def lifecycle(client: Client) -> bytes:
    """A key's whole life, and a Get the server refuses; the key's bytes."""
    usage = CryptographicUsageMask.ENCRYPT | CryptographicUsageMask.DECRYPT
    key = str(client.create_aes_key(256, usage=usage).unique_identifier)
    client.activate(key)
    client.encrypt(key, PLAINTEXT)
    material = client.get(key).object.key_bytes(client.version)
    with pytest.raises(KmipServerError):
        client.get("no-such-object")
    client.retire(key, RevocationReason(RevocationReasonCode.CESSATION_OF_OPERATION).to_item())
    return material


class Lines(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=0)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)

    def at(self, level: int) -> list[str]:
        return [r.getMessage() for r in self.records if r.levelno == level]


@pytest.fixture
def lines() -> Iterator[Lines]:
    logger = logging.getLogger("kmipkit")
    handler = Lines()
    logger.addHandler(handler)
    try:
        yield handler
    finally:
        kmipkit.disable_logging()
        logger.removeHandler(handler)


# --- Where an error comes from


@pytest.mark.parametrize(
    "kind", [status for status in Status if status not in (Status.OK, Status.CANCELLED)]
)
def test_every_kind_has_the_origin_the_library_says(kind: Status) -> None:
    expected = Origin(_library.lib().kmip_status_origin(kind))
    cls = errors._CLASSES[kind]
    assert cls("made by a program", kind=kind).origin is expected
    assert KmipError("made by a program", kind=kind).origin is expected
    assert issubclass(cls, KmipServerError) == (expected is Origin.SERVER)
    assert issubclass(cls, KmipLibraryError) == (expected is Origin.LIBRARY)


def test_an_error_made_by_hand_does_not_contradict_itself() -> None:
    # As a program written for 0.2.0 makes them.
    assert KmipError("made here").kind is Status.INVALID_ARGUMENT
    assert KmipError("made here", kind=Status.SERVER).origin is Origin.SERVER
    assert kmipkit.ServerError("made here", kind=Status.SERVER).origin is Origin.SERVER
    # Without a kind, that of the class.
    for status, cls in errors._CLASSES.items():
        assert cls("made here").kind is status
    for cls, status in (
        (KmipServerError, Status.SERVER),
        (KmipLibraryError, Status.INVALID_ARGUMENT),
    ):
        made = cls("made here")
        assert made.kind is status
        assert isinstance(made, KmipServerError) == (made.origin is Origin.SERVER)
    # A number that is not a kind is INTERNAL, the library's.
    assert KmipError("made here", kind=999).kind is Status.INTERNAL

    for cls in (KmipServerError, kmipkit.ServerError):
        with pytest.raises(ValueError, match="TIMEOUT is an error of the library"):
            cls("made here", kind=Status.TIMEOUT)
    for cls in (KmipLibraryError, kmipkit.TimeoutFailure):
        with pytest.raises(ValueError, match="SERVER is an error of the server"):
            cls("made here", kind=Status.SERVER)


def test_two_excepts_tell_the_origins_apart(servers: Servers) -> None:
    with Client(options(servers)) as client:
        try:
            client.get("no-such-object")
        except KmipLibraryError:
            pytest.fail("the server answered")
        except KmipServerError as refused:
            assert refused.origin is Origin.SERVER
            assert refused.result_reason == ResultReason.ITEM_NOT_FOUND
            assert refused.message == (
                'KMIP server: Get refused (Item Not Found): "no object no-such-object"'
            )
            assert str(refused) == f"{refused.message}\nhint: {refused.hint}"
            copy = pickle.loads(pickle.dumps(refused))
            assert (copy.origin, copy.message) == (refused.origin, refused.message)
        else:
            pytest.fail("the server has no such object")

    try:
        Client(options(servers, port=1))
    except KmipServerError:
        pytest.fail("nothing listens on port 1")
    except KmipLibraryError as failed:
        assert isinstance(failed, kmipkit.ConnectionFailure)
        assert failed.origin is Origin.LIBRARY
        assert failed.message.startswith("KMIPKit: could not connect to localhost:1")
        assert "os error" not in failed.message
        assert failed.detail is not None
        assert "os error" in failed.detail


def test_an_argument_the_library_refuses_is_its_error() -> None:
    with pytest.raises(kmipkit.InvalidArgument) as refused:
        kmipkit.Profile.find("No Such Product", "1.0.0")
    assert refused.value.message.startswith("KMIPKit: ")
    assert refused.value.origin is Origin.LIBRARY
    assert refused.value.detail is None


# --- The logs


def test_the_logs_are_off_until_turned_on_and_carry_no_secret(
    servers: Servers, lines: Lines
) -> None:
    given = options(servers, username="logs", password=PASSWORD)
    logger = logging.getLogger("kmipkit")
    before = logger.level
    logger.setLevel(1)  # everything would pass: nothing arrives
    assert kmipkit.logging_level() is None
    with Client(given) as client:
        lifecycle(client)
    assert lines.records == []
    logger.setLevel(before)

    # Everything, from several threads.
    kmipkit.enable_logging("trace")
    assert kmipkit.logging_level() == kmipkit.TRACE
    keys: list[bytes] = []
    failures: list[BaseException] = []

    def work(pool: Pool) -> None:
        try:
            with pool.acquire() as client:
                keys.append(lifecycle(client))
        except BaseException as failure:  # noqa: BLE001 - reported below
            failures.append(failure)

    with Pool(given, 2) as pool:
        threads = [threading.Thread(target=work, args=(pool,)) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    assert failures == []
    assert len(keys) == 4
    assert all(re.match(r"kmipkit\.\w+$", r.name) for r in lines.records)
    assert all(r.getMessage().startswith("conn=") for r in lines.records)
    for level in (logging.ERROR, logging.INFO, logging.DEBUG, kmipkit.TRACE):
        assert lines.at(level), f"no line at {level}"
    refusals = [line for line in lines.at(logging.ERROR) if "KMIP server: Get refused" in line]
    assert len(refusals) == 4
    assert "`Client.locate`" in refusals[0]

    text = "\n".join(r.getMessage() for r in lines.records)
    for secret in [*keys, PASSWORD.encode(), PLAINTEXT]:
        assert secret.decode("latin-1") not in text
        assert secret.hex() not in text.lower()
        assert base64.b64encode(secret).decode().rstrip("=") not in text

    # A level leaves out what is more detailed.
    lines.records.clear()
    kmipkit.enable_logging(logging.INFO)
    with Client(given) as client:
        lifecycle(client)
    assert lines.at(logging.INFO)
    assert not lines.at(logging.DEBUG)
    assert not lines.at(kmipkit.TRACE)

    # Off again, and the logger as it was.
    kmipkit.disable_logging()
    assert kmipkit.logging_level() is None
    assert logger.level == before
    lines.records.clear()
    logger.setLevel(1)
    with Client(given) as client:
        lifecycle(client)
    logger.setLevel(before)
    assert lines.records == []


@pytest.mark.parametrize(
    ("given", "level"),
    [
        (logging.CRITICAL, logging.ERROR),
        (logging.WARNING, logging.WARNING),
        (15, logging.INFO),
        (logging.DEBUG, logging.DEBUG),
        (1, 5),
        ("Warning", logging.WARNING),
        ("off", None),
        (logging.CRITICAL + 1, None),
    ],
)
def test_the_levels(lines: Lines, given: int | str, level: int | None) -> None:
    kmipkit.enable_logging(given)
    assert kmipkit.logging_level() == level


def test_what_is_not_a_level_is_refused() -> None:
    with pytest.raises(ValueError, match="'loud' is not a level"):
        kmipkit.enable_logging("loud")
    with pytest.raises(TypeError):
        kmipkit.enable_logging(True)
    assert kmipkit.logging_level() is None


def test_a_handler_that_raises_harms_nothing(servers: Servers, lines: Lines) -> None:
    class Broken(logging.Filter):
        def filter(self, record: logging.LogRecord) -> bool:
            raise RuntimeError("the filter broke")

    lines.addFilter(Broken())
    kmipkit.enable_logging("trace")
    with Client(options(servers)) as client:
        lifecycle(client)


def test_a_line_of_a_newer_library_arrives(lines: Lines, monkeypatch: pytest.MonkeyPatch) -> None:
    kmipkit.enable_logging("trace")
    lines.records.clear()
    _logs._line(None, 9, b"kmipkit::client", b"conn=- call=- more detailed than any")
    _logs._line(None, 3, b"kmipkit_probe::run", b"conn=- call=- of another part")
    assert [(r.name, r.levelno, r.getMessage()) for r in lines.records] == [
        ("kmipkit.client", kmipkit.TRACE, "conn=- call=- more detailed than any"),
        ("kmipkit", logging.INFO, "conn=- call=- of another part"),
    ]

    class Newer:
        def kmip_log_level(self) -> int:
            return 9

    with monkeypatch.context() as patched:
        patched.setattr(_library, "lib", Newer)
        assert kmipkit.logging_level() == kmipkit.TRACE


def test_only_the_hint_of_a_failure_is_in_the_names_of_python() -> None:
    failure = 'call failed: "kmip_locate"; hint: `kmip_locate`; hint: `kmip_get`'
    assert _logs._in_python(1, failure) == (
        'call failed: "kmip_locate"; hint: `Client.locate`; hint: `Client.get`'
    )
    other = 'loaded the profile "a; hint: kmip_locate"'
    assert _logs._in_python(3, other) == other
    assert _logs._in_python(1, "call failed: kmip_locate") == "call failed: kmip_locate"


def test_a_handler_turns_the_logs_off_while_another_thread_does() -> None:
    """In a process of its own: two that waited for each other would keep the
    others of this one waiting."""
    out, err = run("""
import faulthandler, logging, threading, time, kmipkit
faulthandler.dump_traceback_later(20, exit=True)
entered = threading.Event()
class TurnsOff(logging.Handler):
    def emit(self, record):
        if not entered.is_set():
            entered.set()
            time.sleep(0.3)
            kmipkit.disable_logging()
logging.getLogger("kmipkit").addHandler(TurnsOff())
kmipkit.enable_logging("trace")
def connect():
    try:
        kmipkit.Client(kmipkit.Options(host="localhost", port=1))
    except kmipkit.KmipLibraryError:
        pass
working = threading.Thread(target=connect)
working.start()
entered.wait()
kmipkit.disable_logging()
working.join()
print(kmipkit.logging_level())
""")
    assert (out, err) == (["None"], "")


def test_the_logs_are_not_turned_on_once_the_interpreter_ends() -> None:
    """What is registered before the logs are turned on runs after they are
    turned off for the exit: nothing turns them on again."""
    out, err = run("""
import atexit, kmipkit
def late():
    kmipkit.enable_logging("trace")
    print(kmipkit.logging_level())
atexit.register(late)
kmipkit.enable_logging("trace")
print(kmipkit.logging_level())
""")
    assert (out, err) == (["5", "None"], "")


PROGRAM = """
import sys, kmipkit
print(kmipkit.logging_level())
try:
    kmipkit.Client(kmipkit.Options(host="localhost", port=1))
except kmipkit.KmipLibraryError as failed:
    print(failed.kind.name)
"""


def run(program: str, **environment: str) -> tuple[list[str], str]:
    clean = {k: v for k, v in os.environ.items() if not k.startswith("KMIPKIT_LOG")}
    done = subprocess.run(
        [sys.executable, "-c", program],
        env={**clean, **environment},
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert done.returncode == 0, done.stderr
    return done.stdout.splitlines(), done.stderr


def test_the_environment_turns_them_on(tmp_path: Path) -> None:
    out, err = run(PROGRAM)
    assert out == ["None", "CONNECTION"]
    assert err == ""

    out, err = run(PROGRAM, KMIPKIT_LOG="debug")
    assert out == ["10", "CONNECTION"]
    assert " ERROR kmipkit::client: conn=" in err
    assert "KMIPKit: could not connect to localhost:1" in err

    file = tmp_path / "kmipkit.log"
    out, err = run(PROGRAM, KMIPKIT_LOG="error", KMIPKIT_LOG_FILE=str(file))
    assert out == ["40", "CONNECTION"]
    assert err == ""
    assert "KMIPKit: could not connect to localhost:1" in file.read_text(encoding="utf-8")

    out, err = run(PROGRAM, KMIPKIT_LOG="loud")
    assert out[0] == "None"
    assert len(err.splitlines()) == 1
    assert "is not a level" in err


def test_the_interpreter_ends_with_the_logs_on(servers: Servers) -> None:
    """Clients left open, and a thread still calling, when the interpreter
    goes: no line is given to a Python that is no longer there."""
    program = f"""
import logging, threading, time, kmipkit
logging.basicConfig()
kmipkit.enable_logging("trace")
options = kmipkit.Options(host="localhost", port={servers.tls_port}, ca_file={str(servers.ca)!r},
    certificate_file={str(servers.certificate)!r}, key_file={str(servers.key)!r})
left = kmipkit.Client(options)
def work():
    client = kmipkit.Client(options)
    try:
        while True:
            client.locate()
    except Exception:
        # Closed at the exit. A thread that prints its error then is what
        # Python 3.10 aborts for, whatever the library does.
        pass
threading.Thread(target=work, daemon=True).start()
time.sleep(0.3)
print("done")
"""
    for _ in range(5):
        out, err = run(program)
        assert out == ["done"]
        assert "Fatal" not in err
        assert "kmipkit.client" in err
