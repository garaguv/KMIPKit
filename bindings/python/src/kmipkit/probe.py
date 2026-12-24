"""The probe: what a KMIP server needs beyond the standard, measured setting
by setting and written as a profile, with nothing of its own left on the
server (docs/python/probe.md in the repository).

    from kmipkit import Options, ProbeOptions, probe

    result = probe.run(ProbeOptions(connection=Options(host="kms.example.com")))
    print(result.profile)

`run` measures from a program's own code, `cleanup` finishes what a run
that was killed left, and `command` is the whole command `kmipkit-probe`,
which installing the package brings (`main`).

Whatever ends a run, its objects are destroyed before the function returns
or raises: its end, a failure, `ProbeStop.now()`, or Ctrl-C, as many times as
it comes, which raises `ProbeInterrupted` once that is done. The work is done
by a thread of its own, so that the one that called can be interrupted
meanwhile.
"""

from __future__ import annotations

import os
import signal
import sys
import threading
import weakref
from collections.abc import Callable, Sequence
from ctypes import byref, c_char_p, c_int32, c_size_t, c_uint32, c_void_p, cast, pointer, sizeof
from dataclasses import dataclass
from enum import IntEnum
from typing import Any, TypeVar

from . import _convert, _ffi, _library
from ._life import Uncopied
from ._values import number, set_field
from .client import Options, _path, options_to_c
from .constants import (
    ProbeExit,
    ProbeOutcome,
    ProbeRemains,
    ProbeTransport,
    ProbeVerdict,
    Version,
)
from .errors import KmipError, check

_T = TypeVar("_T")
_E = TypeVar("_E", bound=IntEnum)

# How often the thread that waits looks whether it was interrupted: on
# Windows, Ctrl-C does not wake a thread that waits for a lock.
_LOOK = 0.1


def _lib() -> Any:
    if not _library.has_probe():
        raise RuntimeError("the KMIPKit library was built without the probe")
    return _library.lib()


class ProbeStop(Uncopied):
    """What stops a run of the probe from another thread (`kmip_probe_stop`
    in C): given in `ProbeOptions.stop`. Once told to stop, it stays so: a
    run needs a new one."""

    def __init__(self) -> None:
        lib = _lib()
        handle = lib.kmip_probe_stop_new()
        if not handle:
            raise MemoryError("kmip_probe_stop_new gave nothing")
        self._handle: int = handle
        self._finalizer = weakref.finalize(self, lib.kmip_probe_stop_free, handle)
        # Not when the program ends: an exit handler of it may still use it.
        self._finalizer.atexit = False

    def now(self) -> None:
        """Tells the run to end: the request under way is waited for, its
        objects are destroyed, and `run` returns with `ProbeResult.stopped`,
        `ProbeExit.FAILED` and no profile. From any thread, also from
        `ProbeOptions.progress`, at any moment (before the run starts, too)
        and as many times as wanted."""
        _lib().kmip_probe_stop_now(self._handle)


@dataclass(kw_only=True)
class ProbeOptions:
    """What a run of the probe is told. Only `connection` is required: what
    is 0, empty or None is the default.

    Attributes:
        connection: The server and how to reach it: `host`, the fields of
            TLS, the waiting (`timeout_ms`, `connect_timeout_ms`,
            `exchange_timeout_ms`), `username` and `password` or
            one item in `credentials`, `https_path`, and in `versions` the
            versions of KMIP to measure (none: every one the server answers
            in). The probe opens every connection and
            tries every setting itself, so any other field that is set is
            an `InvalidArgument` that names it.
        tls_port: The port of KMIP over TLS. 0: 5696.
        https_port: The port of KMIP over HTTPS. 0: 9998.
        transports: The ways of talking to the server to measure
            (`ProbeTransport`). None of them: the four. Keep one in TTLV:
            JSON and XML are compared with it.
        vendor: The vendor tables of the product (`"cosmian"`):
            `extension_names` is measured with them. None: it is not.
        product: The product's name in the profile. None: what the server
            says it is. If the server does not say it, the run measures
            nothing without this: `ProbeExit.FAILED`, and
            `ProbeResult.problems` says what to give.
        product_version: Its version in the profile. None: the server's,
            and required in the same way if it gives none.
        product_vendor: Who makes it. None: the *Vendor Identification* the
            server gives, and required in the same way if it gives none. It
            is not `vendor`, which names tables of the library.
        run: The identifier of the run, in the names of its objects
            (`kmipkit-probe-<run>-<n>`): letters and digits, at most 32.
            None: a new one. `cleanup` takes that of the run to clean up.
        date: The date of the notes of the profile, `YYYY-MM-DD`. None:
            today, in UTC.
        ledger: A file, which must not be there, where the run lists its
            objects as it goes: the only file it writes. `cleanup` reads it.
            None: none, and then nothing lists what a run that was killed
            had made.
        read_only: Send nothing that creates or changes anything: the
            settings that need an object are not measured.
        record: Keep every exchange, without credentials or key material:
            `ProbeResult.transcript`.
        replay: A transcript to play back instead of talking to a server,
            with the `run` and the `date` of its run.
        progress: Told each request before it is sent: its number and what
            it asks. It is called by the thread that measures, not by the
            one that called `run`; an exception of it is reported by
            `sys.unraisablehook` and stops nothing.
        stop: What stops the run from another thread. None: only Ctrl-C.
    """

    connection: Options
    tls_port: int = 0
    https_port: int = 0
    transports: Sequence[int] = ()
    vendor: str | None = None
    product: str | None = None
    product_version: str | None = None
    product_vendor: str | None = None
    run: str | None = None
    date: str | None = None
    ledger: str | os.PathLike[str] | None = None
    read_only: bool = False
    record: bool = False
    replay: str | None = None
    progress: Callable[[int, str], None] | None = None
    stop: ProbeStop | None = None


@dataclass(frozen=True)
class ProbeFinding:
    """What was found for one setting.

    Attributes:
        setting: The setting, by its name in a profile: `mask_names`.
        outcome: What was found (`ProbeOutcome`; a number this package does
            not know stays a number).
        value: The value the server needs, by its name in a profile
            (`ProbeOutcome.NEEDS`); None otherwise.
        why: Why (`ProbeOutcome.NOT_PROBED`, `CONFLICT`); None otherwise.
        text: The outcome in the words of the report.
        evidence: The numbers of the requests that show it in the report.
        details: What was found on each transport and version.
    """

    setting: str
    outcome: ProbeOutcome | int
    value: str | None
    why: str | None
    text: str
    evidence: tuple[int, ...]
    details: tuple[str, ...]


@dataclass(frozen=True)
class ProbeObservation:
    """Something seen of the server that no setting changes: what it answers
    to a *Query Function*, whether it has an operation it lists, which
    attributes it sends otherwise than KMIP defines them.

    Attributes:
        subject: What was looked at, by its name in KMIP: `Query Extension
            Map`.
        transport: The way of talking to the server.
        version: The version of KMIP of the messages.
        verdict: What KMIP says of it (`ProbeVerdict`).
        text: What was seen, in one line.
        evidence: The numbers of the requests that show it in the report.
    """

    subject: str
    transport: ProbeTransport | int
    version: Version | int
    verdict: ProbeVerdict | int
    text: str
    evidence: tuple[int, ...]


@dataclass(frozen=True)
class ProbeObject:
    """An object the probe made, and what remains of it.

    Attributes:
        unique_identifier: Its *Unique Identifier*.
        name: Its name, `kmipkit-probe-<run>-<n>`.
        kind: What it is, in a few words.
        destroyed: What the server answered to *Destroy*.
        remains: What remains of it (`ProbeRemains`). Only
            `ProbeRemains.LEFT` may still be usable: `cleanup` tries again.
        remains_text: The same in words, with what the server said.
    """

    unique_identifier: str
    name: str
    kind: str
    destroyed: str
    remains: ProbeRemains | int
    remains_text: str


@dataclass(frozen=True)
class ProbeLost:
    """Objects that may be on the server although the probe cannot say so:
    the answer to the request that made them was lost, and the server does
    not tell them from others.

    Attributes:
        names: The names they would have.
        why: Why it is not known.
    """

    names: tuple[str, ...]
    why: str


@dataclass(frozen=True)
class ProbeResult:
    """What `run` or `cleanup` found and did.

    Attributes:
        exit: How it ended: `ProbeExit.DONE`, `FAILED` or `NEEDS_PERSON`,
            the exit codes of the command.
        stopped: Whether it was stopped before it had measured everything
            (`ProbeStop.now()`, Ctrl-C).
        run: The identifier of the run.
        problems: Why it did not end with `DONE`, for people.
        vendor_identification: The *Vendor Identification* the server gave,
            or None. This and the three after it are None after a cleanup.
        server_name: The *Server Name* it gave, or None.
        product_name: The *Product Name* it gave, or None.
        server_version: The *Server Version* it gave, or None.
        findings: What was found for each setting; none after a cleanup.
        observations: What was seen of the server that no setting changes;
            none after a cleanup.
        objects: Each object of the run, and what remains of it.
        lost: Where the probe cannot say whether an object is there.
        profile: The profile, as text: for a file, or for
            `Profile.load_text`. None if it could not be written.
        report: The report, in Markdown: every request and what it showed.
        transcript: Every exchange, if `record` asked for them.
        replay_mismatch: Where a run played back differed from its
            transcript, or None.
    """

    exit: ProbeExit | int
    stopped: bool
    run: str
    problems: tuple[str, ...]
    vendor_identification: str | None
    server_name: str | None
    product_name: str | None
    server_version: str | None
    findings: tuple[ProbeFinding, ...]
    observations: tuple[ProbeObservation, ...]
    objects: tuple[ProbeObject, ...]
    lost: tuple[ProbeLost, ...]
    profile: str | None
    report: str
    transcript: str | None
    replay_mismatch: str | None


class ProbeInterrupted(KeyboardInterrupt):
    """A run of the probe that Ctrl-C stopped: its cleanup has run. It is a
    `KeyboardInterrupt`, so a program that does not catch it ends as with
    any other.

    Attributes:
        result: What the run had found, and what remains of its objects.
    """

    def __init__(self, result: ProbeResult) -> None:
        super().__init__("the probe was interrupted: its cleanup has run")
        self.result = result


def run(options: ProbeOptions) -> ProbeResult:
    """Measures what the server needs beyond the standard. It takes from some
    seconds to minutes, and opens its own connections.

    Whatever was found is a result, not an exception: so is a run that could
    not be done (`ProbeResult.exit`, `problems`). Options that cannot be are
    an `InvalidArgument`, before anything is sent.

    Ctrl-C (`KeyboardInterrupt`) stops the measuring, waits until the
    objects of the run are destroyed and raises `ProbeInterrupted`. Any other
    exception a signal handler of the program raises does the same, and is
    raised as it is. A second one changes nothing: the cleanup is waited for,
    and the first is the one raised.
    """
    stop = _checked(options).stop or ProbeStop()
    return _result_in_a_thread(lambda: _call("kmip_probe_run", options, stop), stop)


def cleanup(options: ProbeOptions) -> ProbeResult:
    """Destroys what a run that was killed left, and nothing else: the
    objects `options.ledger` lists, or those with the names of
    `options.run`. Of the other options it reads `connection`, the ports and
    `transports`, which are those of the run. It can be repeated. Nothing
    stops it: Ctrl-C is raised when it is done (`ProbeInterrupted`)."""
    stop = ProbeStop()
    _checked(options)
    return _result_in_a_thread(lambda: _call("kmip_probe_cleanup", options, stop), stop)


def command(arguments: Sequence[str], stop: ProbeStop | None = None) -> int:
    """The command `kmipkit-probe`, whole, with its options (docs/probe.md)
    and the variables `KMIPKIT_PROBE_*`, where the passwords go: it writes on
    the standard output and error of the process (its file descriptors, not
    `sys.stdout`) and the files of the run. Gives its exit code.

    `stop` stops it, as Ctrl-C does: it cleans up first. `main` is this for
    the arguments and the signals of the process.
    """
    if isinstance(arguments, str):
        raise TypeError("arguments is a list of texts, not one text")
    if stop is not None and not isinstance(stop, ProbeStop):
        raise TypeError(f"stop is a ProbeStop, not {type(stop).__name__}")
    stop = stop or ProbeStop()
    given = stop

    def work() -> int:
        keep = _convert.Keep()
        texts = [keep.text(argument, "arguments") for argument in arguments]
        array = (c_char_p * max(len(texts), 1))(*texts)
        code = c_int32(1)
        error = c_void_p()
        status = _lib().kmip_probe_command(
            cast(array, _ffi.FUNCTIONS["kmip_probe_command"][1][0]),
            c_size_t(len(texts)),
            given._handle,
            byref(code),
            byref(error),
        )
        check(status, error)
        return code.value

    return _in_a_thread(work, stop, None)


def main() -> int:
    """The program `kmipkit-probe`: `command` with the arguments of the
    process. Ctrl-C or SIGTERM, as many times as they come, stop the
    measuring, and the objects are destroyed before it ends with 1."""
    try:
        stop = ProbeStop()

        def told(signum: int, frame: object) -> None:
            del signum, frame
            stop.now()

        signal.signal(signal.SIGINT, told)
        signal.signal(signal.SIGTERM, told)
        code = command(sys.argv[1:], stop)
        # It is done: one that comes now must not change how it ended.
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        return code
    except (KmipError, OSError, RuntimeError, ValueError) as error:
        print(f"kmipkit-probe: {error}", file=sys.stderr)
        return 1


# ---------------------------------------------------------------------------
# The thread that measures
# ---------------------------------------------------------------------------


def _result_in_a_thread(work: Callable[[], ProbeResult], stop: ProbeStop) -> ProbeResult:
    return _in_a_thread(work, stop, ProbeInterrupted)


def _in_a_thread(
    work: Callable[[], _T], stop: ProbeStop, interrupted: Callable[[_T], BaseException] | None
) -> _T:
    """What `work` gives, done by a thread of its own: the one that calls
    waits where Python can interrupt it, as it cannot inside the library.
    When it is, `stop` is told, `work` is waited for (it cleans up), however
    many times it is interrupted again, and the first interruption is raised:
    `interrupted(what work gave)` if it is a `KeyboardInterrupt`, or as it
    came."""
    given: list[_T] = []
    failed: list[BaseException] = []
    done = threading.Event()
    # Who takes it decides whether the work is done: the thread, or the one
    # that calls, interrupted before there was a thread.
    begun = threading.Lock()

    def target() -> None:
        if not begun.acquire(blocking=False):
            return
        try:
            given.append(work())
        except BaseException as error:  # noqa: BLE001 - raised by the thread that waits
            failed.append(error)
        finally:
            done.set()

    # Not a daemon: the interpreter does not exit while it cleans up.
    thread = threading.Thread(target=target, name="kmipkit-probe", daemon=False)
    told: list[BaseException] = []
    try:
        thread.start()
    except BaseException as interruption:
        if begun.acquire(blocking=False):
            raise  # no thread, or one that will do nothing
        told.append(interruption)
    _wait(done, stop, told)
    if told:
        if given and interrupted is not None and type(told[0]) is KeyboardInterrupt:
            raise interrupted(given[0]) from None
        raise told[0]
    if failed:
        raise failed[0]
    return given[0]


def _wait(done: threading.Event, stop: ProbeStop, told: list[BaseException]) -> None:
    """Waits for `done`, whatever interrupts it: each interruption goes to
    `told`, and tells `stop`."""
    while True:
        # Twice, for one that comes while another is noted.
        try:
            try:
                if told:
                    stop.now()
                while not done.wait(_LOOK):
                    pass
                return
            except BaseException as interruption:  # noqa: BLE001 - raised once it is done
                told.append(interruption)
        except BaseException as interruption:  # noqa: BLE001 - the same
            told.append(interruption)


# ---------------------------------------------------------------------------
# To C and back
# ---------------------------------------------------------------------------


def _checked(options: ProbeOptions) -> ProbeOptions:
    if not isinstance(options, ProbeOptions):
        raise TypeError(f"expected ProbeOptions, not {type(options).__name__}")
    if options.stop is not None and not isinstance(options.stop, ProbeStop):
        raise TypeError(f"ProbeOptions.stop is a ProbeStop, not {type(options.stop).__name__}")
    return options


def _call(function: str, options: ProbeOptions, stop: ProbeStop) -> ProbeResult:
    """Calls `kmip_probe_run` or `kmip_probe_cleanup` and copies its result."""
    keep = _convert.Keep()
    handle = c_void_p()
    error = c_void_p()
    try:
        c = _options_to_c(options, stop, keep)
        status = getattr(_lib(), function)(byref(c), byref(handle), byref(error))
    finally:
        keep.wipe()
    check(status, error)
    assert handle.value is not None
    try:
        return _read(handle.value)
    finally:
        _lib().kmip_probe_result_free(handle)


def _options_to_c(options: ProbeOptions, stop: ProbeStop, keep: _convert.Keep) -> Any:
    c = _ffi.kmip_probe_options()
    c.size = sizeof(_ffi.kmip_probe_options)
    connection, _ = options_to_c(options.connection, keep)
    keep.alive.append(connection)
    c.connection = pointer(connection)
    for name in ("tls_port", "https_port", "read_only", "record"):
        set_field(c, name, getattr(options, name), f"ProbeOptions.{name}")
    if options.transports:
        transports = [number(t, c_uint32, "ProbeOptions.transports") for t in options.transports]
        c.transports.items = keep.array(c_uint32, transports)
        c.transports.count = len(transports)
    for name in ("vendor", "product", "product_version", "product_vendor", "run", "date", "replay"):
        value = getattr(options, name)
        if value is not None:
            setattr(c, name, keep.text(value, f"ProbeOptions.{name}"))
    c.ledger = _path(options.ledger, keep, "ProbeOptions.ledger")
    progress = options.progress
    if progress is not None:
        told = progress

        def called(user: int | None, request: int, what: bytes) -> None:
            del user
            told(request, what.decode("utf-8", "replace"))

        c.progress = _ffi.kmip_probe_progress(called)
    c.stop = stop._handle
    # The structure holds the functions, and `keep` the rest.
    return c


def _text(value: bytes | None) -> str | None:
    return None if value is None else value.decode("utf-8", "replace")


def _words(value: bytes | None) -> str:
    return _text(value) or ""


def _member(kind: type[_E], value: int) -> _E | int:
    try:
        return kind(value)
    except ValueError:
        return value


def _read(handle: int) -> ProbeResult:
    """A copy of a `kmip_probe_result`."""
    lib = _lib()

    def each(count: Any, at: Any) -> list[Any]:
        return [at(handle, index) for index in range(count(handle))]

    problems = each(lib.kmip_probe_result_problem_count, lib.kmip_probe_result_problem_at)
    findings = each(lib.kmip_probe_result_finding_count, lib.kmip_probe_result_finding_at)
    seen = each(lib.kmip_probe_result_observation_count, lib.kmip_probe_result_observation_at)
    objects = each(lib.kmip_probe_result_object_count, lib.kmip_probe_result_object_at)
    lost = each(lib.kmip_probe_result_lost_count, lib.kmip_probe_result_lost_at)

    return ProbeResult(
        exit=_member(ProbeExit, lib.kmip_probe_result_exit(handle)),
        stopped=bool(lib.kmip_probe_result_stopped(handle)),
        run=_words(lib.kmip_probe_result_run(handle)),
        problems=tuple(_words(problem) for problem in problems),
        vendor_identification=_text(lib.kmip_probe_result_vendor_identification(handle)),
        server_name=_text(lib.kmip_probe_result_server_name(handle)),
        product_name=_text(lib.kmip_probe_result_product_name(handle)),
        server_version=_text(lib.kmip_probe_result_server_version(handle)),
        findings=tuple(_finding(found.contents) for found in findings),
        observations=tuple(_observation(each_seen.contents) for each_seen in seen),
        objects=tuple(_object(made.contents) for made in objects),
        lost=tuple(_lost(missing.contents) for missing in lost),
        profile=_text(lib.kmip_probe_result_profile(handle)),
        report=_words(lib.kmip_probe_result_report(handle)),
        transcript=_text(lib.kmip_probe_result_transcript(handle)),
        replay_mismatch=_text(lib.kmip_probe_result_replay_mismatch(handle)),
    )


def _finding(c: Any) -> ProbeFinding:
    return ProbeFinding(
        setting=_words(c.setting),
        outcome=_member(ProbeOutcome, c.outcome),
        value=_text(c.value),
        why=_text(c.why),
        text=_words(c.text),
        evidence=tuple(c.evidence.items[i] for i in range(c.evidence.count)),
        details=tuple(_words(c.details.items[i]) for i in range(c.details.count)),
    )


def _observation(c: Any) -> ProbeObservation:
    return ProbeObservation(
        subject=_words(c.subject),
        transport=_member(ProbeTransport, c.transport),
        version=_member(Version, c.version),
        verdict=_member(ProbeVerdict, c.verdict),
        text=_words(c.text),
        evidence=tuple(c.evidence.items[i] for i in range(c.evidence.count)),
    )


def _object(c: Any) -> ProbeObject:
    return ProbeObject(
        unique_identifier=_words(c.unique_identifier),
        name=_words(c.name),
        kind=_words(c.kind),
        destroyed=_words(c.destroyed),
        remains=_member(ProbeRemains, c.remains),
        remains_text=_words(c.remains_text),
    )


def _lost(c: Any) -> ProbeLost:
    return ProbeLost(
        names=tuple(_words(c.names.items[i]) for i in range(c.names.count)), why=_words(c.why)
    )


__all__ = [
    "ProbeExit",
    "ProbeFinding",
    "ProbeInterrupted",
    "ProbeLost",
    "ProbeObject",
    "ProbeObservation",
    "ProbeOptions",
    "ProbeOutcome",
    "ProbeRemains",
    "ProbeResult",
    "ProbeStop",
    "ProbeTransport",
    "ProbeVerdict",
    "cleanup",
    "command",
    "main",
    "run",
]
