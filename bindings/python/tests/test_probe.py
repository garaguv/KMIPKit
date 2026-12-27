"""The probe from Python, against the server of the Rust tests that departs
from KMIP: it finds what every language finds
(`crates/kmipkit-probe/tests/scenarios`), and the server is afterwards as it
was, however the run ended.
"""

from __future__ import annotations

import dataclasses
import os
import re
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

import pytest

import kmipkit
from kmipkit import (
    InvalidArgument,
    Options,
    ProbeInterrupted,
    ProbeOptions,
    ProbeResult,
    ProbeStop,
    Profile,
    probe,
)
from kmipkit.constants import MaskNames, ProbeExit, ProbeOutcome, ProbeRemains, ProbeTransport

from .conftest import ROOT, Servers

TESTS = ROOT / "crates" / "kmipkit-probe" / "tests"
SCENARIOS = sorted((TESTS / "scenarios").glob("*.txt"))
TRANSCRIPT = TESTS / "transcripts" / "cosmian-kms-5.30.0.jsonl"
REPLAYED = ["--host", "localhost", "--vendor", "cosmian", "--run", "interop5300"]
COMMAND = [sys.executable, "-c", "import sys; from kmipkit.probe import main; sys.exit(main())"]


def connection(servers: Servers) -> Options:
    return Options(
        host="127.0.0.1",
        server_name="localhost",
        ca_file=servers.ca,
        certificate_file=servers.certificate,
        key_file=servers.key,
    )


def canonical(result: ProbeResult, state: str) -> str:
    """The result as the README of the scenarios writes it."""

    def line(*parts: object) -> str:
        return "\t".join("" if part is None else str(part) for part in parts) + "\n"

    out = line("exit", int(result.exit)) + line("stopped", "yes" if result.stopped else "no")
    out += line("run", result.run)
    out += "".join(line("problem", problem) for problem in result.problems)
    out += line(
        "identity",
        result.vendor_identification,
        result.server_name,
        result.product_name,
        result.server_version,
    )
    for found in result.findings:
        evidence = ",".join(str(request) for request in found.evidence)
        out += line(
            "finding",
            found.setting,
            int(found.outcome),
            found.value,
            found.why,
            found.text,
            evidence,
            " / ".join(found.details),
        )
    for seen in result.observations:
        out += line(
            "observation",
            seen.subject,
            int(seen.transport),
            seen.version,
            int(seen.verdict),
            ",".join(str(request) for request in seen.evidence),
            seen.text,
        )
    for made in result.objects:
        out += line(
            "object",
            made.unique_identifier,
            made.name,
            made.kind,
            int(made.remains),
            made.remains_text,
            made.destroyed,
        )
    for lost in result.lost:
        out += line("lost", ",".join(lost.names), lost.why)
    out += line("server", state)
    if result.profile is not None:
        out += "profile\n" + result.profile
    return re.sub(r"kmipkit-probe \d+\.\d+\.\d+", "kmipkit-probe X.Y.Z", out)


def test_there_are_scenarios() -> None:
    assert len(SCENARIOS) > 5


@pytest.mark.parametrize("path", SCENARIOS, ids=[path.stem for path in SCENARIOS])
def test_common_probe_scenarios(servers: Servers, path: Path) -> None:
    asked, expected = path.read_text(encoding="utf-8").split("\nexpect\n", 1)
    server, *lines = asked.split("\n")
    tls, https = servers.probe(server.removeprefix("server "))
    stop = ProbeStop()
    options = ProbeOptions(
        connection=connection(servers),
        tls_port=tls,
        https_port=https,
        run="ab12cd34",
        date="2026-12-10",
        stop=stop,
    )
    work = probe.run
    for line in lines:
        name, _, value = line.partition(" ")
        if name == "vendor":
            options.vendor = value
        elif name in ("product", "product-version", "product-vendor"):
            setattr(options, name.replace("-", "_"), value)
        elif name == "read-only":
            options.read_only = True
        elif name == "transports":
            options.transports = [ProbeTransport(int(number)) for number in value.split(",")]
        elif name == "stop":
            options.progress = lambda _, what, at=value: stop.now() if what.startswith(at) else None
        elif name == "cleanup":
            work = probe.cleanup
        else:
            raise AssertionError(f"not a line of a scenario: {line}")
    result = work(options)
    assert canonical(result, servers.state(tls)) == expected
    assert result.report.startswith("# ")
    assert result.transcript is None and result.replay_mismatch is None


def test_the_numbers_are_names(servers: Servers) -> None:
    tls, https = servers.probe("cosmian")
    asked: list[tuple[int, str]] = []
    result = probe.run(
        ProbeOptions(
            connection=connection(servers),
            tls_port=tls,
            https_port=https,
            record=True,
            progress=lambda number, what: asked.append((number, what)),
        )
    )
    assert result.exit is ProbeExit.DONE
    assert len(result.run) == 8
    outcomes = {found.setting: found.outcome for found in result.findings}
    assert outcomes["mask_names"] is ProbeOutcome.NEEDS
    assert outcomes["tag_names"] is ProbeOutcome.STANDARD_WORKS
    assert [made.remains for made in result.objects] == [ProbeRemains.RECORD]
    assert [number for number, _ in asked] == sorted({number for number, _ in asked})
    assert result.transcript is not None
    assert result.profile is not None
    Profile.validate(result.profile)
    assert "PRIVATE KEY" not in result.transcript


def test_the_limits_of_the_connection_count(servers: Servers) -> None:
    there = dataclasses.replace(connection(servers), max_message_size=40, max_depth=8)
    tls, _https = servers.probe("cosmian")
    result = probe.run(
        ProbeOptions(
            connection=there, tls_port=tls, transports=[ProbeTransport.TTLV_TLS], read_only=True
        )
    )
    # No answer fits.
    assert result.exit is ProbeExit.FAILED


def test_what_cannot_be_is_refused(servers: Servers, tmp_path: Path) -> None:
    def refused(said: str, **options: object) -> None:
        there = options.pop("connection", connection(servers))
        # Nothing listens there: it is refused before anything is sent.
        given = ProbeOptions(connection=there, tls_port=1, https_port=1, **options)  # type: ignore[arg-type]
        with pytest.raises(InvalidArgument, match=said) as error:
            probe.run(given)
        assert error.value.message.startswith("KMIPKit: ")
        assert "kmip_" not in str(error.value) and "KMIP_" not in str(error.value)

    refused("connection.port is not for a probe", connection=Options(host="127.0.0.1", port=5696))
    refused(
        "connection.mask_names is not for a probe",
        connection=Options(host="127.0.0.1", mask_names=MaskNames.NUMBER),
    )
    refused("transports: 5 is not one of ProbeTransport.TTLV_TLS", transports=[5])
    refused("vendor acme", vendor="acme")
    refused("run a/b: letters and digits", run="a/b")
    refused("date today: YYYY-MM-DD", date="today")
    refused("replay: ", replay="not a transcript")
    with pytest.raises(TypeError, match="expected ProbeOptions"):
        probe.run(connection(servers))  # type: ignore[arg-type]
    with pytest.raises(TypeError, match=r"ProbeOptions\.tls_port"):
        probe.run(ProbeOptions(connection=connection(servers), tls_port="5696"))  # type: ignore[arg-type]
    with pytest.raises(InvalidArgument, match="neither a ledger"):
        probe.cleanup(ProbeOptions(connection=connection(servers)))
    with pytest.raises(TypeError, match="not one text"):
        probe.command("--help")

    # A server that is not there, and a ledger that cannot be written, are
    # results.
    there = ProbeOptions(connection=connection(servers), tls_port=1, https_port=1)
    result = probe.run(there)
    assert result.exit is ProbeExit.FAILED and result.problems and result.profile is None
    there.ledger = tmp_path / "missing" / "ledger"
    assert "cannot write the ledger" in probe.run(there).problems[0]


def test_a_library_without_the_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(kmipkit._library, "_missing", frozenset({"probe"}))
    with pytest.raises(RuntimeError, match="built without the probe"):
        ProbeStop()


def test_stopped_from_another_thread(servers: Servers) -> None:
    tls, https = servers.probe("cosmian")
    measuring = threading.Event()
    stop = ProbeStop()
    options = ProbeOptions(
        connection=connection(servers),
        tls_port=tls,
        https_port=https,
        stop=stop,
        progress=lambda number, _: measuring.set() if number == 40 else None,
    )

    def stops() -> None:
        measuring.wait(60)
        stop.now()
        stop.now()

    other = threading.Thread(target=stops)
    other.start()
    result = probe.run(options)
    other.join()
    assert result.exit is ProbeExit.FAILED
    assert result.stopped
    assert "interrupted" in result.problems[0]
    assert len(result.objects) == 1
    assert servers.state(tls).startswith("untouched 0 1 Create,Destroy")


@pytest.mark.parametrize("moment", ["before", "connecting", "creating"])
def test_a_stop_at_any_moment(servers: Servers, moment: str) -> None:
    """Of a server slow to accept a connection and to make a key."""
    tls, https = servers.probe("slow")
    stop = ProbeStop()
    later = threading.Timer(0.1, stop.now)
    told: list[str] = []

    def progress(number: int, what: str) -> None:
        del number
        told.append(what)
        if what.startswith("Create"):
            later.start()

    if moment == "before":
        stop.now()
    elif moment == "connecting":
        later.start()
    result = probe.run(
        ProbeOptions(
            connection=connection(servers),
            tls_port=tls,
            https_port=https,
            stop=stop,
            progress=progress,
        )
    )
    assert result.stopped and result.exit is ProbeExit.FAILED and result.profile is None
    state = servers.state(tls)
    if moment == "creating":
        assert len(result.objects) == 1 and told[-1].startswith("Create")
        assert state.startswith("untouched 0 1 Create,Destroy")
    else:
        assert result.objects == () and told == []
        assert state.strip() == "untouched 0 0"


# An exit handler that stops runs, registered before the stop is made: Python
# calls it after those of the library.
AT_THE_END = """
import atexit
from kmipkit import ProbeStop

@atexit.register
def told():
    print("alive" if stop._finalizer.alive else "freed")
    stop.now()

stop = ProbeStop()
"""


def test_a_stop_lasts_as_long_as_the_program() -> None:
    printed = subprocess.run(
        [sys.executable, "-c", AT_THE_END], capture_output=True, text=True, timeout=60, check=False
    )
    assert (printed.returncode, printed.stdout.strip()) == (0, "alive"), printed.stderr


def test_an_exception_of_the_progress_stops_nothing(
    servers: Servers, monkeypatch: pytest.MonkeyPatch
) -> None:
    reported: list[object] = []
    monkeypatch.setattr(sys, "unraisablehook", lambda args: reported.append(args.exc_value))

    def progress(number: int, what: str) -> None:
        del what
        if number == 5:
            raise ValueError("mine")

    tls, https = servers.probe("readable-attributes")
    result = probe.run(
        ProbeOptions(
            connection=connection(servers), tls_port=tls, https_port=https, progress=progress
        )
    )
    assert result.exit is ProbeExit.DONE
    assert [str(error) for error in reported] == ["mine"]
    assert servers.state(tls).startswith("untouched 0 ")


# Runs a program that interrupts itself, as Ctrl-C would, at one of the moments
# of `docs/probe.md`, "Stopping a run".
INTERRUPTED = """
import os, signal, sys, threading, time
from kmipkit import Options, ProbeInterrupted, ProbeOptions, ProbeStop, probe
directory, tls, https, moment = sys.argv[1:]

class Told(BaseException):
    pass

def told(signum, frame):
    raise Told

def interrupt(signum=signal.SIGINT):
    os.kill(os.getpid(), signum)

def progress(number, what):
    if moment == "connecting":
        print("measured", what)
    elif what.startswith("Create"):
        # While the server makes the key, and while it is destroyed.
        times = {"twice": 2, "many": 30}.get(moment, 1)
        for n in range(times):
            signum = signal.SIGTERM if moment == "other" else signal.SIGINT
            threading.Timer(0.1 + 0.03 * n, interrupt, [signum]).start()

signal.signal(signal.SIGTERM, told)
# What a shell starts in the background ignores Ctrl-C, and so do its children.
signal.signal(signal.SIGINT, signal.default_int_handler)
options = ProbeOptions(
    connection=Options(
        host="127.0.0.1", server_name="localhost", ca_file=f"{directory}/ca.pem",
        certificate_file=f"{directory}/client.pem", key_file=f"{directory}/client.key",
    ),
    tls_port=int(tls), https_port=int(https), progress=progress,
)
if moment == "connecting":
    threading.Timer(0.1, interrupt).start()
if moment == "end":
    # The program ends while a thread of its own, that nobody waits for, is in
    # a run.
    options.stop = ProbeStop()
    threading.Thread(target=probe.run, args=[options], daemon=True).start()
    time.sleep(0.2)
    options.stop.now()
    sys.exit()
try:
    probe.run(options)
except ProbeInterrupted as interrupted:
    result = interrupted.result
    print("interrupted", int(result.exit), result.stopped, len(result.objects),
          [int(made.remains) for made in result.objects])
except Told:
    print("told")
"""


@pytest.mark.skipif(sys.platform == "win32", reason="os.kill ends the process on Windows")
@pytest.mark.parametrize(
    ("moment", "said", "state"),
    [
        ("connecting", "interrupted 1 True 0 []", "untouched 0 0"),
        ("creating", "interrupted 1 True 1 [2]", "untouched 0 1 Create,Destroy"),
        ("twice", "interrupted 1 True 1 [2]", "untouched 0 1 Create,Destroy"),
        ("many", "interrupted 1 True 1 [2]", "untouched 0 1 Create,Destroy"),
        ("other", "told", "untouched 0 1 Create,Destroy"),
        ("end", "", "untouched 0 0"),
    ],
)
def test_an_interruption_at_any_moment(
    servers: Servers, moment: str, said: str, state: str
) -> None:
    tls, https = servers.probe("slow")
    printed = subprocess.run(
        [sys.executable, "-c", INTERRUPTED, str(servers.ca.parent), str(tls), str(https), moment],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert printed.stdout.strip() == said, printed.stderr
    assert servers.state(tls).startswith(state)
    assert "Create" in state or servers.state(tls).strip() == state


# Interrupted before anything, and while the thread that measures starts.
STARTING = """
import os, signal, threading, time
from kmipkit import ProbeStop, probe

def work():
    time.sleep(0.5)
    print("cleaned", flush=True)

start = threading.Thread.start
def interrupted(thread):
    if at == "before":
        raise KeyboardInterrupt
    start(thread)
    if at == "after":
        # As if it came before the thread said its number.
        thread._ident = None
        raise KeyboardInterrupt
    raise RuntimeError("can't start new thread")
threading.Thread.start = interrupted

for at in ("before", "after"):
    try:
        probe._in_a_thread(work, ProbeStop(), None)
    except KeyboardInterrupt:
        print("interrupted", at, flush=True)
"""


def test_an_interruption_while_the_thread_starts() -> None:
    printed = subprocess.run(
        [sys.executable, "-c", STARTING], capture_output=True, text=True, timeout=60, check=False
    )
    said = ["interrupted before", "cleaned", "interrupted after"]
    assert printed.stdout.splitlines() == said, printed.stderr


def test_a_system_without_threads(monkeypatch: pytest.MonkeyPatch, servers: Servers) -> None:
    def none(thread: threading.Thread) -> None:
        raise RuntimeError("can't start new thread")

    tls, https = servers.probe("cosmian")
    options = ProbeOptions(connection=connection(servers), tls_port=tls, https_port=https)
    monkeypatch.setattr(threading.Thread, "start", none)
    with pytest.raises(RuntimeError, match="can't start new thread"):
        probe.run(options)


def test_the_example(servers: Servers, tmp_path: Path) -> None:
    tls, https = servers.probe("cosmian")
    example = ROOT / "bindings" / "python" / "examples" / "probe.py"
    variables = {
        "KMIP_HOST": "localhost",
        "KMIP_PORT": str(tls),
        "KMIP_HTTPS_PORT": str(https),
        "KMIP_CA": str(servers.ca),
        "KMIP_CERT": str(servers.certificate),
        "KMIP_KEY": str(servers.key),
    }
    printed = subprocess.run(
        [sys.executable, str(example)],
        cwd=tmp_path,
        env={**os.environ, **variables},
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert printed.returncode == 0, printed.stderr
    for line in ("Cosmian KMS 5.30.0", "  mask_names: number", "and destroyed it\n"):
        assert line in printed.stdout
    Profile.validate((tmp_path / "profile.yaml").read_text(encoding="utf-8"))
    assert not list(tmp_path.glob("*.ledger"))
    assert servers.state(tls).startswith("untouched 0 1 ")


# ---------------------------------------------------------------------------
# The command
# ---------------------------------------------------------------------------


def test_the_command_writes_the_files_of_every_language(servers: Servers, tmp_path: Path) -> None:
    """Played back, it writes byte for byte what the Rust library gives for
    the same transcript."""
    expected = tmp_path / "expected"
    expected.mkdir()
    servers.replay(expected)
    arguments = [*REPLAYED, "--date", "2026-12-16", "--replay", str(TRANSCRIPT)]
    printed = subprocess.run(
        [*COMMAND, *arguments], cwd=tmp_path, capture_output=True, timeout=120, check=False
    )
    assert printed.returncode == 0, printed.stderr
    for name in ("profile.yaml", "report.md"):
        written = (tmp_path / f"cosmian-kms-5.30.0-{name}").read_bytes()
        assert written == (expected / name).read_bytes()


def test_the_command_says_what_is_wrong(tmp_path: Path) -> None:
    def run(*arguments: str, **variables: str) -> tuple[int, str, str]:
        done = subprocess.run(
            [*COMMAND, *arguments],
            cwd=tmp_path,
            env={**os.environ, **variables},
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=120,
            check=False,
        )
        return done.returncode, done.stdout, done.stderr

    code, out, _ = run("--help")
    assert code == 0 and "--read-only" in out
    code, _, errors = run()
    assert code == 1 and "--host" in errors
    code, _, errors = run("--help", KMIPKIT_LIBRARY=str(tmp_path / "none.so"))
    assert code == 1 and errors.startswith("kmipkit-probe: the KMIPKit C library")


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no signals to send")
@pytest.mark.parametrize("name", ["SIGINT", "SIGTERM", "SIGKILL"])
def test_the_command_is_told_to_end_or_killed(servers: Servers, tmp_path: Path, name: str) -> None:
    tls, https = servers.probe("cosmian")
    base = [*COMMAND, "--host", "127.0.0.1", "--server-name", "localhost"]
    base += ["--tls-port", str(tls), "--https-port", str(https), "--ca", str(servers.ca)]
    base += ["--cert", str(servers.certificate), "--key", str(servers.key), "--out", str(tmp_path)]

    def ledgers() -> list[Path]:
        return list(tmp_path.glob("*.ledger"))

    with subprocess.Popen(base, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        # The ledger has the key once the server has answered with it.
        _until(lambda: any(b"fake-" in ledger.read_bytes() for ledger in ledgers()))
        # As many times as wanted: the cleanup is not cut.
        for _ in range(1 if name == "SIGKILL" else 5):
            child.send_signal(getattr(signal, name))
            time.sleep(0.01)
        _, errors = child.communicate(timeout=120)
    if name == "SIGKILL":
        assert child.returncode == -signal.SIGKILL
        assert servers.state(tls).startswith("untouched 1 0 ")
        cleaned = subprocess.run(
            [*base, "--cleanup"], capture_output=True, text=True, timeout=120, check=False
        )
        assert cleaned.returncode == 0, cleaned.stderr
    else:
        assert child.returncode == 1, errors
        assert b"interrupted" in errors
    assert servers.state(tls).startswith("untouched 0 1 ")


def _until(happened: Callable[[], bool]) -> None:
    end = time.monotonic() + 60
    while not happened():
        assert time.monotonic() < end, "it never happened"
        time.sleep(0.005)


def test_interrupted_is_a_keyboard_interrupt() -> None:
    assert issubclass(ProbeInterrupted, KeyboardInterrupt)
